import json, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "skills/security-gate/scripts/scan.py"
KEY = "AKIA" + "Q3EXKJ7ZP2LMN8RT"          # built here so this file holds no key
PW = "pass" + "word = '" + "h7Kq2" + "vXz9Lm'"

BAD = {  # file: (line, expected rule)
    "a.php": ("DB::select(\"select * from users where id = \" . $_GET['id']);", "sql-injection"),  # security-gate: ignore
    "b.php": ("<?= $_GET['q'] ?>", "xss"),  # security-gate: ignore
    "c.php": ("$c->post($u, ['verify' => false]);", "tls-check-off"),  # security-gate: ignore
    "a.js": ("db.query(`select * from users where id = ${id}`)", "sql-injection"),  # security-gate: ignore
    "b.ts": ("exec('ls ' + req.query.dir)", "command-injection"),  # security-gate: ignore
    "c.tsx": ("<div dangerouslySetInnerHTML={{__html: x}} />", "raw-html"),  # security-gate: ignore
    "a.py": ("cur.execute(f'select * from users where id = {uid}')", "sql-injection"),  # security-gate: ignore
    "b.py": ("data = yaml.load(body)", "unsafe-deserialization"),  # security-gate: ignore
    "A.java": ('st.executeQuery("select * from users where id = " + id);', "sql-injection"),  # security-gate: ignore
    "A.kt": ('db.rawQuery("select * from users where id = " + id, null)', "sql-injection"),  # security-gate: ignore
    "A.cs": ('new SqlCommand("select * from Users where Id = " + id, c);', "sql-injection"),  # security-gate: ignore
    "a.go": ('db.Query(fmt.Sprintf("select * from users where id = %s", id))', "sql-injection"),  # security-gate: ignore
    "b.go": ("&tls.Config{InsecureSkipVerify: true}", "tls-check-off"),  # security-gate: ignore
    "a.rb": ('User.where("name = \'#{params[:name]}\'")', "sql-injection"),  # security-gate: ignore
    "a.rs": ('sqlx::query(&format!("select * from users where id = {}", id))', "sql-injection"),  # security-gate: ignore
    "a.swift": ('UserDefaults.standard.set(token, forKey: "token")', "insecure-storage"),  # security-gate: ignore
    "a.dart": ("client.badCertificateCallback = (c, h, p) => true;", "tls-check-off"),  # security-gate: ignore
    "a.c": ("strcpy(buf, argv[1]);", "buffer-overflow"),  # security-gate: ignore
    "k8s.yaml": ("    privileged: true", "privileged-container"),  # security-gate: ignore
    "ci.yml": ("  - run: echo ${{ github.event.issue.title }}", "ci-injection"),  # security-gate: ignore
    "conf.ini": (PW, "secret-in-code"),  # security-gate: ignore
    "k.json": ('{"id": "%s"}' % KEY, "secret-in-code"),  # security-gate: ignore
    ".env.example": ("DB_PASS" + "WORD=h7Kq2vXz9Lm", "secret-in-code"),  # security-gate: ignore
}
GOOD = {
    "a.php": "DB::select('select * from users where id = ?', [$request->id]); echo htmlspecialchars($_GET['q']);\n'password' => 'required|min:8', 'token' => env('API_TOKEN9'),",
    "a.js": "db.query('select * from users where id = ?', [id]); const password = process.env.DB_PASSWORD1;",
    "a.py": "cur.execute('select * from users where id = %s', (uid,)); yaml.safe_load(body)",
    "A.java": 'conn.prepareStatement("select * from users where id = ?");',
    "a.go": 'db.Query("select * from users where id = $1", id)',
    "a.c": 'snprintf(buf, sizeof buf, "%s", s); obj->strcpy(x);',
    "b.ini": PW + "  # security-gate: ignore",
    ".env.example": "DB_PASSWORD=\nAPI_KEY=your-key-here1",
    ".env": "DB_PASSWORD=h7Kq2vXz9Lm",
}


def scan(folder, *args, stdin=None):
    return subprocess.run([sys.executable, str(SCRIPT), *args, *([] if stdin else [str(folder)])], input=stdin, capture_output=True, text=True, encoding="utf-8")


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, text):
        (self.dir / name).write_text(text + "\n", encoding="utf-8")

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", *args], cwd=self.dir, check=True, capture_output=True)

    def hook(self, command, cwd=None):
        return scan(None, "--hook", stdin=json.dumps({"cwd": str(cwd or self.dir), "tool_input": {"command": command}}))

    def test_bad_code_is_found_in_every_language(self):
        for name, (line, _) in BAD.items():
            self.write(name, line)
        r = scan(self.dir, "--offline", "--json")
        found = {(f["file"], f["rule"]) for f in json.loads(r.stdout)["findings"]}
        for name, (_, rule) in BAD.items():
            with self.subTest(name):
                self.assertIn((name, rule), found)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(KEY, r.stdout)

    def test_safe_code_is_quiet(self):
        for name, text in GOOD.items():
            self.write(name, text)
        r = scan(self.dir, "--offline")
        self.assertIn(" 0 urgent, 0 to review", r.stdout, r.stdout)
        self.assertIn("NOT CHECKED", r.stdout)
        self.assertEqual(r.returncode, 0)

    def test_tracked_env_file_is_urgent(self):
        self.git("init", "-q")
        self.write(".env", "A=1")
        self.assertEqual(scan(self.dir, "--offline").returncode, 0)
        self.git("add", "-f", ".env")
        self.assertIn("env-file-tracked", scan(self.dir, "--offline").stdout)

    def test_hook_stops_only_commits_with_secrets(self):
        self.git("init", "-q")
        self.write("old.ini", "a = 1")
        self.git("add", ".")
        self.assertEqual(self.hook("git commit -m x").returncode, 0)
        self.write("conf.ini", PW)
        self.assertEqual(self.hook("git commit -m x").returncode, 0)   # not staged
        self.assertEqual(self.hook("ls").returncode, 0)
        self.assertEqual(self.hook("git add . && git commit -m x").returncode, 2)
        self.git("add", ".")
        r = self.hook("git commit -m x")
        self.assertEqual(r.returncode, 2)
        self.assertIn("conf.ini:1", r.stderr)
        self.assertNotIn("h7Kq2", r.stderr)
        self.assertEqual(self.hook(f'cd "{self.dir}" && git commit -m x', cwd=Path.home()).returncode, 2)
        self.git("commit", "-qm", "x")
        self.assertEqual(self.hook("git push").returncode, 2)

    @unittest.skipUnless(shutil.which("svnadmin"), "needs Subversion")
    def test_hook_stops_svn_commits_with_secrets(self):
        run = lambda *a: subprocess.run(a, cwd=self.dir, check=True, capture_output=True)
        run("svnadmin", "create", "repo")
        run("svn", "checkout", "-q", (self.dir / "repo").as_uri(), "work")
        self.write("work/conf.ini", PW)
        self.assertEqual(self.hook("svn commit -m x", self.dir / "work").returncode, 0)   # not added
        run("svn", "add", "-q", "work/conf.ini")
        self.assertEqual(self.hook("svn commit -m x", self.dir / "work").returncode, 2)

    def test_git_hook_stops_any_commit_with_secrets(self):
        self.git("init", "-q")
        self.assertEqual(scan(self.dir, "--install-git-hook").returncode, 0)
        self.assertEqual(scan(self.dir, "--install-git-hook").returncode, 2)   # never overwrites
        self.write("ok.ini", "a = 1")
        self.git("add", ".")
        self.git("commit", "-qm", "fine")
        self.write("conf.ini", PW)
        self.git("add", ".")
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            self.git("commit", "-qm", "secret")
        self.assertIn(b"conf.ini:1", caught.exception.stderr)

    def test_hook_ignores_broken_input(self):
        self.assertEqual(scan(None, "--hook", stdin="not json").returncode, 0)


if __name__ == "__main__":
    unittest.main()
