---
name: security-gate
description: Security check for any codebase and language. Scans for leaked secrets, injection, XSS, broken access control, unsafe config and vulnerable packages, then confirms, fixes and tests each finding. Use before committing, pushing, deploying or finishing work on login, permissions, uploads, input handling, APIs, settings or dependencies, and when asked for a security review, audit, pentest fix or "is this safe?".
---

# Security gate

Work through these steps in order. A step that cannot run is reported as **not checked**, never as passed.

## 1. Scan

```bash
python "<this skill's folder>/scripts/scan.py" <project folder>
```

Use `python3` where `python` does not exist. The scan covers PHP, JavaScript, TypeScript, Python, Java, Kotlin, C#, Go, Ruby,
Rust, Swift, Dart, C, C++, Terraform, Kubernetes and GitHub Actions. It runs the package audit tools that are installed, and Semgrep
if present. `URGENT` needs a decision now. `REVIEW` needs a look. `NOT CHECKED` goes in your report.

The scan matches single lines. It cannot see missing login checks or bad logic, so step 2 is not optional.

## 2. Read the code the scan cannot judge

For a small change, read what changed and what it touches. For a full review, read the whole request path.

1. List every way in: routes, webhooks, uploads, queue jobs, scheduled jobs, mobile and internal APIs.
2. For each one ask: who may call it, where is that checked **on the server**, and can user A reach user B's record by changing an ID?
3. Follow outside input to where it is used: SQL, shell, file path, HTML, redirect, outgoing URL, email, log, AI prompt.
4. Work through `references/checklist.md`, and the parts of `references/languages.md` for the languages in use.

Treat a key that ships in a browser or mobile app as public. It cannot protect an endpoint that writes data.

## 3. Confirm before reporting

Report a finding only when you can name the input, the path it takes and what an attacker gains. Check for a guard elsewhere
(middleware, base class, framework default). If you cannot tell, say "needs checking" and say what would settle it.

## 4. Fix

- Fix the shared cause, not one caller. Then search for the same mistake in the rest of the code.
- Add a test that fails without the fix.
- Run the project's own tests.
- A leaked secret must be **changed at the provider**. Deleting it from the code is not enough.
- Do not weaken or skip a check to get a pass. Do not add `security-gate: ignore` without the user's agreement.
- Ask before changing passwords, live servers or data, and before testing a site the user does not own.

To stop secrets in later commits, offer the user the Git guard: `scan.py --install-git-hook <project folder>`.

Never print a secret in chat, logs, commits or reports. Give the file and line.

## 5. Check the live site, if there is one and the user owns it

```bash
bash "<this skill's folder>/scripts/check_site.sh" https://example.com /login
```

It reads status codes, headers and cookies only.

## 6. Report

| Severity | Where | What an attacker can do | Fixed? | Test |
|---|---|---|---|---|

Then list what was **not checked** and what only the user can do (change keys, firewall, deploy).
Do not say a project is "secure". Say what was checked and what was found.
