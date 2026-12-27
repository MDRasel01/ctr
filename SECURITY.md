# Security

All the protection lives on the server (`apps-script/Code.gs`). The page in the browser only shows what the server sends, so a client who edits the page or calls the server directly still cannot get past these rules.

## What is in place

### Accounts and passwords
1. **Passwords are never stored.** Only a PBKDF2-HMAC-SHA256 hash is kept, with a random salt for each user.
2. **Secret pepper.** A random secret in Script properties is mixed into every hash, so a copy of the sheet alone is not enough to crack passwords.
3. **Password rules.** At least 10 characters, with letters and numbers, checked on the server.
4. **Admin approval.** New accounts are `pending` and cannot log in until you approve them.
5. **No account guessing.** Sign-up gives the same answer whether or not an email is already registered, and a wrong email or password gives the same error.
6. **Same timing.** A password hash is computed even when the email doesn't exist, so response time doesn't reveal it either.
7. **Admin password removed after setup.** `setup()` deletes `ADMIN_PASSWORD` from Script properties after creating the admin, and does nothing if an admin already exists.

### Login and sessions
8a. **Stricter admin account.** Only one admin email (`contactrasel7@gmail.com`). The admin password needs 12+ characters with upper case, lower case, a number and a symbol, and the public demo password is refused. 3 wrong admin passwords lock the admin login for 1 hour, and the admin is logged out after 15 idle minutes.
8b. **The admin email can't be taken.** Nobody can sign up as a client with the admin email.
8c. **Password change ends every session.** After a password change, all older logins of that account stop working. Lockouts and password changes are written to the Activity log.
8. **Lockout.** 5 wrong passwords lock that email for 15 minutes.
9. **Random session tokens.** 256-bit tokens. The server keeps only a SHA-256 hash of each token.
10. **Session limits.** A session ends after 30 minutes without activity and after 6 hours in total. The page also logs out after 30 idle minutes.
11. **Token kept out of the URL.** It sits in the tab's sessionStorage and is removed when the tab closes or the user logs out.
12. **Instant block.** Blocking a client ends all their sessions on their next request.

### Access control
13. **One entry point.** The browser can call only `doGet()` and `api()`. All other functions end with `_`, which Apps Script keeps private.
14. **Role checks on every call.** Each action is on a client list or an admin list. A client calling an admin action gets "Not allowed".
15. **Clients only see their own data.** The client id always comes from the session, never from what the browser sends.

### Data
16. **Input checks.** Length limits, an email format check, fixed choices for type, priority and status, control characters removed, and links accepted only if they start with `http://` or `https://`.
17. **Formula injection blocked.** Any text starting with `=`, `+`, `-` or `@` is saved as plain text, so it can never run as a formula in the sheet.
18. **Append-only log with a hash chain.** Every action is a new row holding the hash of the previous row. Editing or deleting an old row breaks the chain, and the Activity log shows "a record was altered".
19. **Server time only.** Every timestamp is set on the server, never taken from the browser.
20. **No lost writes.** A script lock stops two people writing at the same moment from breaking the chain.
21. **Rate limits.** At most 20 sign-ups an hour in total, and 30 requests an hour for each client.
22. **No leaked errors.** Users see a plain message; technical details go only to your Apps Script logs.

### In the page
23. **Everything shown is escaped**, so a request containing HTML or script shows as text and never runs.
24. **No framing by other sites** (`XFrameOptionsMode.DEFAULT`), which blocks clickjacking.
25. **No referrer** is sent with outgoing links: they open with `rel="noopener noreferrer"`.

### Google sign-in
26. **Token checked on the server.** Google verifies the signature; the server checks the client ID, issuer, expiry and that the email is verified.
27. **Only Gmail and Workspace addresses**, where Google is the authority on who owns the email.
28. **Approval still applies.** A new Google account is `pending` until you approve it.
29. **Old password dropped.** The first Google sign-in of a client removes their password and ends their older sessions.

## What is still up to you

- **Keep the Google Sheet private.** Anyone with edit access to the sheet can see emails and change data. The hash chain will show changes to the log, but not changes to the Users sheet.
- **Protect your Google account** with 2-step verification. The whole system runs as you.
- **Use a strong admin password**, different from any other password.
- **Deploy a new version after every code update** (Manage deployments → Edit → New version).
- **No password reset yet.** If a client forgets their password, block the account and ask them to sign up again with a new email, or delete their row in the Users sheet.
- **Demo mode is not secure.** When `index.html` is opened without Apps Script, it runs a demo in the browser with demo logins. Only the Apps Script deployment is meant for real clients.

## Reporting a problem

If you find a security issue, open a private message to the repository owner rather than a public issue.
