#!/usr/bin/env python3
"""Security scan for any codebase. Python 3.10+, no packages needed.

  scan.py [folder]    scan the folder, audit its dependencies, run Semgrep if installed
  scan.py --hook      Claude Code hook: stop a commit or push that contains a secret
  scan.py --install-git-hook [folder]   stop every Git commit with a secret, whoever makes it

Exit code: 0 nothing urgent, 1 urgent findings, 2 could not run (or, as a hook, blocked).
Add "security-gate: ignore" to a line to skip it. Secrets are never printed.
"""
import argparse, json, os, re, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SKIP_DIRS = {".git", ".svn", ".hg", "node_modules", "vendor", "venv", ".venv", "__pycache__", "dist", "build", "target",
             "bin", "obj", ".next", ".nuxt", ".gradle", ".idea", ".vs", "Pods", "storage", "coverage", ".dart_tool", ".terraform"}
MAX_BYTES = 1_500_000
IGNORE = "security-gate: ignore"
U, V = "URGENT", "REVIEW"

PHP, JS, PY, JVM = "php", "js jsx ts tsx mjs cjs vue svelte", "py", "java kt kts scala groovy"
CS, GO, RB, RS = "cs cshtml razor", "go", "rb erb", "rs"
SWIFT, DART, C = "swift m mm", "dart", "c h cc cpp cxx hpp"
WEB_IN = r"(?:\$_(?:GET|POST|REQUEST|COOKIE)|\$request\b|request\(\))"
JS_IN = r"req(?:uest)?\.(?:query|body|params|headers|cookies)"
PY_IN = r"request\.(?:args|form|values|json|GET|POST|query_params|data)"
SQL = r"(?:select\s.+?\sfrom|insert\s+into|update\s.+?\sset|delete\s+from)\b"

# (rule, level, file extensions, pattern, advice)
RULES = [
    ("sql-injection", U, PHP, rf"(?i)(?:query|prepare|raw|select|statement|unprepared)\s*\(\s*[^;]*{SQL}[^'\"]*(?:\{{?{WEB_IN}|['\"]\s*\.\s*[^,;]*{WEB_IN})", "Bind the value as a parameter"),
    ("command-injection", U, PHP, rf"\b(?:exec|shell_exec|system|passthru|popen|proc_open)\s*\([^;]*{WEB_IN}", "Do not pass input to a shell"),
    ("code-injection", U, PHP, rf"\b(?:eval|assert|include|include_once|require|require_once)\b\s*\(?[^;]*{WEB_IN}", "Never run or include input"),
    ("unsafe-deserialization", U, PHP, rf"\bunserialize\s*\([^;]*{WEB_IN}", "Use JSON"),
    ("xss", U, PHP, r"(?:\becho\b|<\?=)(?![^;]*(?:htmlspecialchars|htmlentities|intval|\(int\)|\be\())[^;]*\$_(?:GET|POST|REQUEST|COOKIE)", "Escape with htmlspecialchars()"),
    ("raw-html", V, PHP, r"\{!!", "Check that this can never hold user input"),
    ("open-redirect", V, PHP, r"(?:Redirect::back\(|redirect\(\)->back\()", "On public forms use a fixed page: the Referer is set by the visitor"),
    ("trusts-all-proxies", V, PHP, r"\$proxies\s*=\s*['\"]\*", "List only your real proxies"),
    ("sql-injection", U, JS, rf"(?i)(?:query|execute|raw)\w*\s*\(\s*(?:`[^`]*{SQL}[^`]*\$\{{|['\"][^'\"]*{SQL}[^'\"]*['\"]\s*\+)", "Use placeholders"),
    ("command-injection", U, JS, rf"\bexec(?:Sync)?\s*\([^;]*{JS_IN}", "Use execFile with an argument list"),
    ("code-injection", U, JS, rf"\b(?:eval|Function)\s*\([^;]*{JS_IN}", "Never run input as code"),
    ("raw-html", V, JS, r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|v-html=|\{@html|bypassSecurityTrust)", "Check that this can never hold user input"),
    ("public-secret", U, JS + " env", r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC)_\w*(?:SECRET|PASSWORD|PRIVATE)\w*\s*=", "This is sent to every browser"),
    ("sql-injection", U, PY, rf"(?i)execute\w*\s*\(\s*(?:f['\"][^'\"]*{SQL}[^'\"]*\{{|['\"][^'\"]*{SQL}[^'\"]*['\"]\s*(?:%|\+|\.format))", "Pass parameters separately"),
    ("command-injection", U, PY, rf"(?:os\.system|subprocess\.\w+|os\.popen)\s*\([^#]*{PY_IN}", "Use an argument list without a shell"),
    ("shell-true", V, PY, r"\bshell\s*=\s*True", "Use an argument list without a shell"),
    ("code-injection", U, PY, rf"\b(?:eval|exec)\s*\([^#]*{PY_IN}", "Never run input as code"),
    ("unsafe-deserialization", V, PY, r"(?:\bpickle\.loads?\(|\byaml\.load\((?!.*Safe)|\bmarshal\.loads?\()", "Use JSON or yaml.safe_load"),
    ("sql-injection", U, JVM, rf"(?i)(?:execute\w*|prepareStatement|createQuery|createNativeQuery|rawQuery)\s*\(\s*\"[^\"]*{SQL}[^\"]*\"\s*\+", "Use bound parameters"),
    ("command-injection", V, JVM, r"Runtime\.getRuntime\(\)\.exec\([^)]*\+", "Use ProcessBuilder with a list"),
    ("unsafe-deserialization", V, JVM, r"\bnew\s+ObjectInputStream\s*\(", "Use JSON, or a class filter"),
    ("sql-injection", U, CS, rf"(?i)(?:SqlCommand|FromSqlRaw|ExecuteSqlRaw|CommandText)\w*\s*(?:\(|=)\s*(?:\$\"[^\"]*{SQL}[^\"]*\{{|\"[^\"]*{SQL}[^\"]*\"\s*\+)", "Use parameters or FromSqlInterpolated"),
    ("unsafe-deserialization", U, CS, r"\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|LosFormatter)\b", "Use System.Text.Json"),
    ("raw-html", V, CS, r"@?Html\.Raw\(", "Check that this can never hold user input"),
    ("sql-injection", U, GO, rf"(?i)(?:Query|QueryRow|Exec)\w*\([^)]*(?:Sprintf\(\s*[\"`][^\"`]*{SQL}|[\"`][^\"`]*{SQL}[^\"`]*[\"`]\s*\+)", "Use placeholders"),
    ("command-injection", V, GO, r"exec\.Command(?:Context)?\([^)]*\"(?:sh|bash|cmd)\"", "Run the program directly"),
    ("raw-html", V, GO, r"\btemplate\.HTML\(", "Check that this can never hold user input"),
    ("sql-injection", U, RB, r"(?:where|find_by_sql|order|execute|joins)\s*\(?\s*\"[^\"]*#\{[^}]*params", "Use ? placeholders"),
    ("command-injection", U, RB, r"(?:\bsystem|\bexec|%x|`)[^\n]*#\{[^}]*params", "Pass arguments as a list"),
    ("raw-html", V, RB, r"(?:\.html_safe\b|<%==|\braw\()", "Check that this can never hold user input"),
    ("sql-injection", U, RS, rf"(?i)(?:query|execute)\w*\(\s*&?format!\(\s*\"[^\"]*{SQL}", "Use bind()"),
    ("unsafe-code", V, RS, r"\bunsafe\s*\{", "Explain why this is sound"),
    ("cleartext-traffic", V, "plist", r"NSAllowsArbitraryLoads", "Allow single hosts only"),
    ("cleartext-traffic", V, "xml", r"usesCleartextTraffic\s*=\s*\"true\"", "Use HTTPS"),
    ("insecure-storage", V, SWIFT, r"UserDefaults[^\n]*(?i:token|password|secret)", "Use the Keychain"),
    ("insecure-storage", V, DART + " " + JVM, r"(?:SharedPreferences|prefs)\b[^\n]*(?i:token|password|secret)", "Use the Keystore or flutter_secure_storage"),
    ("buffer-overflow", U, C, r"(?<![\w.>])(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(", "Use the version with a length"),
    ("format-string", V, C, r"(?<!\w)printf\s*\(\s*[a-zA-Z_]\w*\s*\)", "Use printf(\"%s\", value)"),
    ("tls-check-off", U, " ".join([PHP, JS, PY, JVM, CS, GO, RB, RS, DART]),
     r"(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\W+0|verify\s*=\s*False|['\"]verify['\"]\s*=>\s*false|CURLOPT_SSL_VERIFYPEER\W+(?:false|0)|InsecureSkipVerify\s*:\s*true|VERIFY_NONE|danger_accept_invalid_certs\(true|badCertificateCallback[^\n]*=>\s*true|DangerousAcceptAnyServerCertificateValidator)",  # security-gate: ignore
     "Certificate checks must stay on"),
    ("spoofable-ip", V, " ".join([PHP, JS, PY, JVM, CS, GO, RB]), r"(?i)(?:HTTP_CLIENT_IP|HTTP_X_FORWARDED_FOR|['\"]x-forwarded-for['\"])", "Visitors can send this header: do not use it for limits or access"),  # security-gate: ignore
    ("spoofable-host", V, " ".join([PHP, JS, PY, RB]), r"(?i)(?:HTTP_X_FORWARDED_HOST|['\"]x-forwarded-host['\"])", "Build links from a configured address"),  # security-gate: ignore
    ("weak-password-hash", U, " ".join([PHP, JS, PY, JVM, CS, GO, RB]), r"(?i)(?:\bmd5|\bsha1)\s*\(\s*[\w$\->.\['\"]*passw", "Use bcrypt or Argon2"),
    ("open-security-group", V, "tf", r"cidr_blocks\s*=\s*\[\s*\"0\.0\.0\.0/0\"", "Only web ports may be open to everyone"),
    ("privileged-container", U, "yaml yml", r"^\s*privileged\s*:\s*true", "Give single capabilities instead"),
    ("ci-injection", U, "yaml yml", r"run:.*\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|head_commit)|head_ref)", "Pass it through env:"),
]
RULES = [(n, l, set(e.split()), re.compile(p), a) for n, l, e, p, a in RULES]

KEYS = re.compile(r"""(?x)
    -----BEGIN\ (?:RSA\ |EC\ |OPENSSH\ |DSA\ |PGP\ )?PRIVATE\ KEY
  | \b(?:AKIA|ASIA)[0-9A-Z]{16}\b | \bgh[pousr]_[A-Za-z0-9]{36,} | \bgithub_pat_\w{40,}
  | \b[sr]k_live_[0-9A-Za-z]{16,} | \bxox[abprs]-[0-9A-Za-z-]{20,} | \bglpat-[\w-]{20,}
  | \bsk-(?:ant-|proj-)[\w-]{20,} | \bSG\.[\w-]{20,}\.[\w-]{20,} | \bnpm_[A-Za-z0-9]{36}\b""")
ASSIGN = re.compile(r"""(?ix)(?:^|[^a-z])[\w\-]*(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key|login_?key|auth_?key)['"\]]*
    \s*(?:=>|:=|=|:)\s*(['"])(?P<v>[^'"\s]{8,})\1""")
ENV_LINE = re.compile(r"(?i)^\s*(?:export\s+)?\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY|APP_KEY|PRIVATE_KEY)\w*\s*=\s*['\"]?(?P<v>[^'\"\s#]{8,})")
PLACEHOLDER = re.compile(r"(?i)example|sample|change|your|placeholder|dummy|fake|xxx|\*\*\*|<|\$\{|\{\{|%\(|test|todo|localhost|process\.env|env\(|null|^https?://|required|^[\w-]+(?:\.[a-z_-]+)+$")
SAMPLE_ENV = re.compile(r"(?i)example|sample|template|dist$")
TEXT_EXT = set().union(*(r[2] for r in RULES)) | set("json yaml yml toml ini cfg conf config properties env xml sh bash ps1 bat tf tfvars sql txt md html htm twig gradle pem key ipynb".split())


def ext(path):
    return "env" if path.name.startswith(".env") else path.suffix.lower().lstrip(".")


def read(path):
    try:
        if path.stat().st_size > MAX_BYTES or path.name.endswith((".min.js", ".min.css", ".map")):
            return None
        data = path.read_bytes()
        return None if b"\0" in data[:2000] else data.decode("utf-8", "replace")
    except OSError:
        return None


def has_secret(line, kind):
    if KEYS.search(line):
        return True
    m = ENV_LINE.search(line) if kind == "env" else ASSIGN.search(line)
    if not m or PLACEHOLDER.search(m["v"]):
        return False
    return kind == "env" or bool(re.search(r"\d", m["v"]) and re.search(r"[A-Za-z]", m["v"]))


def scan_file(path, secrets_only=False):
    kind, found = ext(path), []
    text = read(path) if kind in TEXT_EXT or path.name == "Dockerfile" else None
    if text is None:
        return found
    # A real .env is where secrets belong; whether it is tracked is checked separately
    look_for_secrets = kind not in ("md",) and not (kind == "env" and not SAMPLE_ENV.search(path.name) and not secrets_only)
    for number, line in enumerate(text.splitlines(), 1):
        if IGNORE in line or len(line) > 5000:
            continue
        if look_for_secrets and has_secret(line, kind):
            found.append((U, "secret-in-code", path, number, "Move it to the environment and change it: it is no longer secret"))
        if not secrets_only:
            for name, level, exts, pattern, advice in RULES:
                if kind in exts and pattern.search(line):
                    found.append((level, name, path, number, advice))
    return found


def walk(root):
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            yield Path(folder) / name


def run(cmd, cwd, timeout=120):
    exe = shutil.which(cmd[0])
    if not exe:
        return None
    try:
        return subprocess.run([exe, *cmd[1:]], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, stdin=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, OSError):
        return None


def tracked(path):
    git = run(["git", "ls-files", "--error-unmatch", path.name], path.parent, 15)
    if git and git.returncode == 0:
        return True
    svn = run(["svn", "info", "--show-item", "revision", path.name], path.parent, 15)
    return bool(svn and svn.returncode == 0 and svn.stdout.strip().lstrip("-").isdigit() and svn.stdout.strip() != "-1")


# file that shows the ecosystem -> (audit command, exit codes that mean "vulnerable packages")
AUDITS = {
    "composer.lock": (["composer", "audit", "--locked", "--no-interaction", "--abandoned=ignore"], None),
    "package-lock.json": (["npm", "audit", "--package-lock-only", "--audit-level=high"], {1}),
    "pnpm-lock.yaml": (["pnpm", "audit", "--audit-level", "high"], {1}),
    "requirements.txt": (["pip-audit", "-r", "requirements.txt"], {1}),
    "Gemfile.lock": (["bundle-audit", "check", "--update"], {1}),
    "Cargo.lock": (["cargo-audit", "audit"], {1}),
    "go.mod": (["govulncheck", "./..."], {3}),
}
OSV_ONLY = ("yarn.lock", "poetry.lock", "uv.lock", "Pipfile.lock", "pubspec.lock", "Podfile.lock", "Package.resolved",
            "pom.xml", "gradle.lockfile", "packages.lock.json", "mix.lock")


def audit(path):
    if path.name in AUDITS:
        cmd, bad = AUDITS[path.name]
        result = run(cmd, path.parent)
        if result:
            if result.returncode == 0:
                return path, "ok", ""
            if bad is None:  # composer: an advisory table, or a failure to run
                bad = {result.returncode} if re.search(r"(?i)advisor(?:y|ies) affecting|CVE-\d", result.stdout + result.stderr) else set()
            failed = re.search(r"(?i)ENOTFOUND|ECONNREFUSED|ENOLOCK|audit endpoint returned an error", result.stdout + result.stderr)
            if result.returncode in bad and not failed:
                return path, "bad", " ".join(cmd)
    result = run(["osv-scanner", "scan", "source", "--lockfile", path.name], path.parent)
    if result and result.returncode in (0, 1):
        return path, "bad" if result.returncode else "ok", "osv-scanner"
    tool = AUDITS[path.name][0][0] + " or osv-scanner" if path.name in AUDITS else "osv-scanner"
    return path, "skipped", tool


def semgrep(root):
    skip = [x for d in sorted(SKIP_DIRS) for x in ("--exclude", d)]
    result = run(["semgrep", "scan", "--metrics", "off", "--quiet", "--json", "--config", "p/default", "--config", "p/secrets", *skip, "."], root, 900)
    try:
        return [(U if r["extra"]["severity"] == "ERROR" else V, "semgrep:" + r["check_id"].split(".")[-1], root / r["path"],
                 r["start"]["line"], r["extra"]["message"].split(". ")[0][:140]) for r in json.loads(result.stdout)["results"]]
    except (AttributeError, ValueError, KeyError):
        return None


def full_scan(root, offline):
    files = list(walk(root))
    found, notes = [f for p in files for f in scan_file(p)], []
    for p in files:
        if ext(p) == "env" and not SAMPLE_ENV.search(p.name) and tracked(p):
            found.append((U, "env-file-tracked", p, 1, "Remove it from version control and change what was in it"))
    if offline:
        notes.append("dependencies and Semgrep (--offline)")
    else:
        locks = [p for p in files if p.name in AUDITS or p.name in OSV_ONLY]
        with ThreadPoolExecutor(4) as pool:
            for path, state, detail in pool.map(audit, locks):
                if state == "bad":
                    found.append((U, "vulnerable-packages", path, 1, f"Run: {detail}"))
                elif state == "skipped":
                    notes.append(f"packages in {path.relative_to(root)} (install {detail}, or it could not run)")
        extra = semgrep(root)
        if extra is None:
            notes.append("deep code analysis (install Semgrep: pip install semgrep)")
        else:
            found += extra
    return len(files), found, notes


def changed_files(command, cwd):
    """Files a git or svn commit/push would send. Returns None if the command is something else."""
    # "cd folder && git commit" and "git -C folder commit"
    for m in re.finditer(r"""(?:\bcd|\bgit\s+-C)\s+(?:"([^"]+)"|'([^']+)'|([^\s;&|]+))""", command):
        folder = next(g for g in m.groups() if g)
        if os.name == "nt":
            folder = re.sub(r"^/([a-zA-Z])/", r"\1:/", folder)
        cwd = os.path.join(cwd, os.path.expanduser(folder))
    lines = lambda cmd: ((r := run(cmd, cwd, 30)) and r.returncode == 0 and r.stdout.splitlines()) or []
    if re.search(r"\bgit\b[^;&|]*\s(?:commit|push)\b", command):
        top = (lines(["git", "rev-parse", "--show-toplevel"]) or [cwd])[0]
        names = lines(["git", "diff", "--cached", "--name-only", "--diff-filter=d"])
        if re.search(r"\bgit\b[^;&|]*\sadd\b|\scommit\b[^;&|]*\s(?:-\w*a\w*|--all)\b", command):
            names += lines(["git", "ls-files", "--modified", "--others", "--exclude-standard", "--full-name", top])
        if re.search(r"\bgit\b[^;&|]*\spush\b", command):
            names += lines(["git", "log", "--name-only", "--pretty=format:", "--diff-filter=d", "HEAD", "--not", "--remotes"])
        return [Path(top) / n for n in sorted(set(filter(None, names)))]
    if re.search(r"\bsvn\b[^;&|]*\s(?:commit|ci)\b", command):
        return [Path(cwd) / line[8:].strip() for line in lines(["svn", "status"]) if line[:1] in "MA" and line[:1].strip()]
    return None


def hook():
    try:
        data = json.load(sys.stdin)
        files = changed_files(data["tool_input"]["command"], data.get("cwd") or ".")
    except (ValueError, KeyError, TypeError):
        return 0
    return report_secrets(files)


def report_secrets(files):
    found = []
    for path in files or []:
        if path.is_file():
            if ext(path) == "env" and not SAMPLE_ENV.search(path.name):
                found.append((U, "env-file", path, 1, "Do not commit .env files"))
            found += scan_file(path, secrets_only=True)
    if not found:
        return 0
    print("security-gate stopped this: it would commit secrets.", file=sys.stderr)
    for _, name, path, line, advice in found[:20]:
        print(f"  {path}:{line} {name}. {advice}", file=sys.stderr)
    print(f'Fix these first. If one is a false alarm, ask the user before adding "{IGNORE}" to that line.', file=sys.stderr)
    return 2


def install_git_hook(root):
    path = run(["git", "rev-parse", "--git-path", "hooks/pre-commit"], root, 15)
    if not path or path.returncode:
        print(f"Not a Git project: {root}", file=sys.stderr)
        return 2
    target = root / path.stdout.strip()
    if target.exists():
        print(f"{target} already exists. Add this line to it:", file=sys.stderr)
    quote = lambda p: "'" + str(p).replace("\\", "/").replace("'", "'\\''") + "'"
    line = f"{quote(sys.executable)} {quote(Path(__file__).resolve())} --staged || exit 1"
    if target.exists():
        print(line, file=sys.stderr)
        return 2
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(f"#!/bin/sh\n{line}\n".encode())
    target.chmod(0o755)
    print(f"Installed {target}")
    return 0


def main():
    parser = argparse.ArgumentParser(description="Security scan for any codebase")
    parser.add_argument("folder", nargs="?", default=".")
    parser.add_argument("--hook", action="store_true", help="run as a Claude Code hook")
    parser.add_argument("--staged", action="store_true", help="check only the files in the next Git commit for secrets")
    parser.add_argument("--install-git-hook", action="store_true", help="run --staged before every commit in this project")
    parser.add_argument("--offline", action="store_true", help="skip package audits and Semgrep")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    if args.hook:
        return hook()
    root = Path(args.folder).resolve()
    if not root.is_dir():
        print(f"Not a folder: {root}", file=sys.stderr)
        return 2
    if args.install_git_hook:
        return install_git_hook(root)
    if args.staged:
        return report_secrets(changed_files("git commit", str(root)))
    count, found, notes = full_scan(root, args.offline)
    found.sort(key=lambda f: (f[0], f[1], str(f[2]), f[3]))
    urgent = sum(f[0] == U for f in found)
    if args.json:
        print(json.dumps({"files": count, "not_checked": notes, "findings": [
            {"level": l, "rule": n, "file": str(p.relative_to(root)), "line": i, "advice": a} for l, n, p, i, a in found]}, indent=1))
    else:
        for level, name, path, line, advice in found:
            print(f"{level} {name} {path.relative_to(root).as_posix()}:{line} - {advice}")
        for note in notes:
            print("NOT CHECKED", note)
        print(f"{count} files, {urgent} urgent, {len(found) - urgent} to review")
    return 1 if urgent else 0


if __name__ == "__main__":
    sys.exit(main())
