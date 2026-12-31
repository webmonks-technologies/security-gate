# Security Gate

<img src="docs/security-gate-banner.png" alt="Security Gate covers five areas: scan for leaked secrets, injection, XSS, unsafe deserialization and weak password hashes; audit packages; review permission checks; block secrets at commit; check the live site for exposed files, headers and cookies" width="100%">

**One skill that makes your AI coding tool check any project for security problems, fix them, and stop secrets before they are committed.**

Works with Claude Code, Antigravity, Codex, Cursor, Gemini CLI, GitHub Copilot, ChatGPT and more.

[![test](https://github.com/webmonks-technologies/security-gate/actions/workflows/test.yml/badge.svg)](https://github.com/webmonks-technologies/security-gate/actions/workflows/test.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

Most security tools give you a long list and leave. Security Gate gives your AI tool a full working method:
**scan → read the code → confirm → fix → test → report**, including a clear list of what was *not* checked.

## Install

### Claude Code

Type this one line in Claude Code (version 2.1.339 or newer):

```
/plugin install webmonks-technologies/security-gate
```

On an older version, enter these **one at a time**:

```
/plugin marketplace add webmonks-technologies/security-gate
/plugin install security-gate@security-gate
/reload-plugins
```

If the **Add marketplace** box is open, type only `webmonks-technologies/security-gate` in it and press Enter.

### Antigravity, Codex, Cursor, Gemini CLI, GitHub Copilot, Windsurf, OpenCode and others

Needs Node.js. Run in a terminal:

```bash
npx skills add webmonks-technologies/security-gate -g
```

It finds the AI tools on your computer and asks which ones to use. To choose yourself, add for example `-a antigravity -a codex -a cursor`.
See [all supported tools](https://github.com/vercel-labs/skills/blob/main/docs/agents.md).

By hand: copy the folder `skills/security-gate` into your project's `.agents/skills/` folder.

### ChatGPT and claude.ai

Download [`security-gate.zip`](https://github.com/webmonks-technologies/security-gate/releases/latest/download/security-gate.zip) and upload it as a skill,
without unpacking it. Whether you can upload skills depends on your plan. Attach your code to the chat: a website cannot see your computer.

### What works where

| | Claude Code plugin | Other AI tools | ChatGPT, claude.ai |
|---|---|---|---|
| Review method, checklists, scanner | Yes | Yes | Yes, on the files you attach |
| Package audit | Yes | Yes | Usually not: needs internet and your tools |
| Commit guard | Built in | Git guard, see below | No |

**Git guard for every tool, and for you.** Run once in each project:

```bash
python path/to/security-gate/scripts/scan.py --install-git-hook path/to/project
```

**Make it a rule.** Add this line to the instructions file of your tool (`CLAUDE.md`, `AGENTS.md` or `GEMINI.md`):

> Before finishing, committing or deploying a change, use the security-gate skill and fix what it confirms.

The scanner needs Python 3.10 or newer. No packages, no account, no API key.

## Use

Ask in your own words:

> Check this project for security problems and fix them.

In Claude Code you can also type `/security-gate:security-gate`.

## What you get

| Part | What it does |
|---|---|
| **Commit guard** | In Claude Code: runs before Claude commits or pushes with Git or commits with SVN. Stops the command if a file holds a key, password or `.env`. |
| **Scanner** | Finds secrets, injection, XSS, unsafe deserialization, turned-off certificate checks, weak password hashes, open cloud rules and CI injection. |
| **Package audit** | Runs the audit tool for your lock file: Composer, npm, pnpm, pip, Bundler, Cargo, Go. Uses `osv-scanner` for others. |
| **Deep analysis** | Runs [Semgrep](https://semgrep.dev) if installed, with metrics switched off. |
| **Review method** | Checks what a scanner cannot see: missing permission checks, access to other users' records, weak internal APIs. |
| **Live site check** | Looks for exposed files, missing headers, unsafe cookies and trusted fake host names on a site you own. |

**Languages in the scanner:** PHP, JavaScript, TypeScript, Python, Java, Kotlin, C#, Go, Ruby, Rust, Swift, Dart, C, C++,
Terraform, Kubernetes and GitHub Actions. Secrets are found in most text files.

## Use it without AI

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
- The Claude Code guard only sees commands that Claude runs. The Git guard covers all commits in a project, but `git commit --no-verify` skips it.
  Neither finds secrets in old commits.
- A clean result is not proof that a project is secure, and it does not replace a penetration test.

False alarm? Add `security-gate: ignore` to that line.

## Credits

Created by [Darshan Baraiya](https://github.com/damku999) at [WebMonks Technologies](https://webmonks.in). Written from scratch. The approach was informed by the [OWASP Top 10](https://owasp.org/Top10/),
[claude-code-owasp](https://github.com/agamm/claude-code-owasp) and [Trail of Bits skills](https://github.com/trailofbits/skills).
Both skill sets go deeper in their areas and work well next to this one.

## Licence

[MIT](LICENSE)

## About WebMonks Technologies

<a href="https://webmonks.in"><img src="docs/webmonks-technologies.png" alt="WebMonks Technologies" height="48"></a>

[WebMonks Technologies](https://webmonks.in) has built web apps, mobile apps and SaaS products since 2015, from Ahmedabad, India. Need help with a security review or a project? [Get in touch](https://webmonks.in) or email [info@webmonks.in](mailto:info@webmonks.in).

Our other open source packages: [github.com/webmonks-technologies](https://github.com/webmonks-technologies).
