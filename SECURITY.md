# Security

All the protection lives on the server (`api/index.js`). The page in the browser only shows what the server sends.

## Accounts
1. Passwords are stored only as scrypt hashes with a random salt for each user.
2. New client accounts are `pending` until the admin approves them.
3. Sign-up gives the same answer whether or not an email is registered.
4. The single admin signs in with Google only. Nobody can sign up with the admin email.
5. Google tokens are checked on the server: signature (by Google), client ID, issuer, expiry and verified Gmail or Workspace email.
6. The first Google sign-in of a password account removes its password and ends its sessions.

## Sessions
7. Random 256-bit tokens; the database keeps only their SHA-256 hash.
8. A session ends after 30 idle minutes (15 for the admin) and after 6 hours.
9. 5 wrong passwords lock that email for 15 minutes. A password change ends every session.

## Data
10. Every action is checked against the role, and clients only reach their own data.
11. Input lengths, choices and links are checked. All SQL uses parameters.
12. The activity log is append-only with a hash chain, and writes are serialised with a database lock.
13. Sign-ups are limited to 20 an hour and requests to 30 an hour per client.
14. Everything shown in the page is escaped.

## What is still up to you
- Protect your Google, Vercel and Neon accounts with 2-step verification.
- Never commit `DATABASE_URL`.
- There is no password reset yet.

## Reporting a problem
Send the repository owner a private message rather than opening a public issue.
