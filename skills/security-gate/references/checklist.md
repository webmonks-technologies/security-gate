# Checklist for any project

Mark each line Pass, Fail or N/A. Fix **[Urgent]** fails the same day.

## Files the web server gives out
- **[Urgent]** The web root is the public or build folder, not the project folder.
- **[Urgent]** Settings files, `.git`, `.svn`, logs, SQL dumps and backups return 403 or 404.
- The blocking rule works on the live server. nginx ignores `.htaccess`.
- Customer uploads live outside the web folder and are served after a permission check.

## Secrets
- **[Urgent]** No real key, password or token in code, sample files, tests or old commits.
- **[Urgent]** Anything that was ever public or committed has been changed.
- Local, test and live each have their own keys. The app does not start with a missing or default key.
- Secrets are compared with a constant-time function, and an empty configured secret blocks everything.

## Login and access
- **[Urgent]** Every route that shows or changes data checks login **and** permission on the server.
- **[Urgent]** A record is fetched for the current user or tenant, not by ID alone.
- **[Urgent]** Internal, sync and webhook endpoints need a server-only secret or a signature, not a key that is also in an app.
- Login, one-time code, resend and password reset are limited per account and per IP address.
- An outsider cannot lock other people's accounts at will.
- Login and forgot-password answers are the same for known and unknown accounts.
- Reset links expire and work once. Sessions change at login and end at logout.
- JWT: algorithm fixed, signature, expiry and audience checked.
- A request cannot set fields such as `role`, `is_admin` or `user_id`.

## Input and output
- No input is joined into SQL, NoSQL, LDAP or shell commands. Sort columns and table names come from a fixed list.
- Output is escaped for its place: HTML, attribute, script, URL. Every raw-HTML call is explained.
- Uploads: type checked from content, size limited, new random name, folder cannot run code.
- File paths never come straight from input. Archives cannot write outside their folder.
- Outgoing URLs from users cannot reach internal addresses (SSRF).
- Untrusted data is never unpacked with a native object format. XML external entities are off.
- State-changing requests have CSRF protection.
- Payments, stock and codes stay correct when two requests arrive together.

## Redirects, hosts and addresses
- Redirects go to fixed or allowed pages, never to a Referer or a URL from the request.
- Links in emails use a configured address. `X-Forwarded-Host` is not trusted.
- The visitor's IP comes from the connection or from your own proxy, not from a header anyone can send.
- CORS lists real origins. It never mirrors the origin while allowing cookies.

## Live settings
- **[Urgent]** Debug mode is off. An error page shows no path, SQL or code.
- **[Urgent]** Development packages and tools are not on the live server.
- Cookies are `Secure`, `HttpOnly` and `SameSite`. HTTPS is forced.
- Headers: HSTS, Content-Security-Policy, `X-Content-Type-Options`, frame protection, `Referrer-Policy`.
- Databases, caches and remote desktop are closed to the internet.
- Behind a CDN, the server accepts traffic only from the CDN.

## Encryption and data
- Passwords use Argon2 or bcrypt. MD5 and SHA-1 are not used for security.
- Tokens come from a cryptographic random source.
- Certificate checks are on for every outgoing call.
- Logs and error emails hold no passwords, hashes, tokens or needless personal data.

## Packages and pipeline
- Lock files are committed. The audit shows no known high or critical problem.
- CI actions and base images are pinned. CI tokens have the least rights.
- Text from issues, branches or pull requests is never placed inside a CI shell command.
- Containers do not run as root or privileged.

## AI features
- Text from users, web pages, files and tools is data, not instructions.
- Model output is treated as untrusted before it reaches HTML, SQL, a shell or a tool.
- Tools have the least rights. Actions that delete, pay or send need a person to confirm.
- Third-party skills, plugins and MCP servers are read before they are installed.

## Watching and recovery
- Failed logins and refused access are logged and somebody gets the alert.
- Backups run, are stored elsewhere, and a restore has been tested.
