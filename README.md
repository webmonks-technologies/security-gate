# Security Gate

**One Claude Code plugin that checks any project for security problems, fixes them, and stops secrets before they are committed.**

[![test](https://github.com/damku999/security-gate/actions/workflows/test.yml/badge.svg)](https://github.com/damku999/security-gate/actions/workflows/test.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

Most security tools give you a long list and leave. Security Gate gives Claude a full working method:
**scan → read the code → confirm → fix → test → report**, including a clear list of what was *not* checked.

## Install

In Claude Code:

```
/plugin marketplace add damku999/security-gate
/plugin install security-gate@security-gate
```

Needs Python 3.10 or newer. No packages, no account, no API key.

## Use

Ask Claude in your own words:

> Check this project for security problems and fix them.

Or type `/security-gate:security-gate`.

## What you get

| Part | What it does |
|---|---|
| **Commit guard** | Runs before Claude commits or pushes with Git or commits with SVN. Stops the command if a file holds a key, password or `.env`. |
| **Scanner** | Finds secrets, injection, XSS, unsafe deserialization, turned-off certificate checks, weak password hashes, open cloud rules and CI injection. |
| **Package audit** | Runs the audit tool for your lock file: Composer, npm, pnpm, pip, Bundler, Cargo, Go. Uses `osv-scanner` for others. |
| **Deep analysis** | Runs [Semgrep](https://semgrep.dev) if installed, with metrics switched off. |
| **Review method** | Checks what a scanner cannot see: missing permission checks, access to other users' records, weak internal APIs. |
| **Live site check** | Looks for exposed files, missing headers, unsafe cookies and trusted fake host names on a site you own. |

**Languages in the scanner:** PHP, JavaScript, TypeScript, Python, Java, Kotlin, C#, Go, Ruby, Rust, Swift, Dart, C, C++,
Terraform, Kubernetes and GitHub Actions. Secrets are found in most text files.

## Use it without Claude

```bash
python skills/security-gate/scripts/scan.py path/to/project            # add --json or --offline
bash skills/security-gate/scripts/check_site.sh https://example.com /login
```

The scanner exits with 1 when it finds something urgent, so it can fail a CI build.

## Privacy

The scanner reads your files on your computer and never prints a secret it finds. Package audit tools send package names and versions
to their own services. Semgrep downloads its rules. Use `--offline` to skip both.

## Limits

- The built-in scanner matches single lines. It gives some false alarms and misses problems spread over several lines. That is why the
  review steps exist, and why Semgrep is worth installing.
- The commit guard only sees commands that Claude runs. It does not cover commits you make yourself, or secrets already in old commits.
- A clean result is not proof that a project is secure, and it does not replace a penetration test.

False alarm? Add `security-gate: ignore` to that line.

## Credits

Written from scratch. The approach was informed by the [OWASP Top 10](https://owasp.org/Top10/),
[claude-code-owasp](https://github.com/agamm/claude-code-owasp) and [Trail of Bits skills](https://github.com/trailofbits/skills).
Both skill sets go deeper in their areas and work well next to this one.

## Licence

[MIT](LICENSE)
