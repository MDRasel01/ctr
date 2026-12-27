# CTR — Client requirement tracker

A tool for freelance web developers. Clients send every change request through one page instead of chat, so nothing gets lost and both sides can see when each request came in.

## Who sees what

**Client (after sign-up and your approval)** sees one page only:
- a small summary at the top: working together since, requests sent, done, in progress, not started
- a form to send a new request
- all their requests as cards, which they can edit (saved as a new version) or withdraw (kept, not deleted)

**Admin (you)** sees:
- **Overview:** summary cards. The big "Clients" card shows active clients and new sign-ups waiting for approval, and opens client management.
- **Clients:** approve or reject sign-ups, block or unblock clients, and open any client to see all their requests with the days between them.
- **Activity log:** every action as a new line, with a check that shows if any record was altered.
- **Change password:** button at the top, for both you and your clients.

## Sign-up flow

1. The client creates an account with name, email and password.
2. The account waits until you approve it in **Clients**.
3. After approval the client can log in. The day you approve counts as the day work started.

## Try it

Open `index.html` from your disk. It runs in **demo mode**: data stays in that browser, and the demo logins are shown on the sign-in page.

## Run it for real (Vercel + Neon)

1. Import this repository into Vercel.
2. In the project, open **Storage** and create a **Neon** Postgres database connected to it. This sets `DATABASE_URL`. Redeploy.
3. Create a Google **OAuth client ID** (Web application) and add your site under **Authorised JavaScript origins**. Put the ID in `CFG.GOOGLE_CLIENT_ID` (`api/index.js`) and `CONFIG.GOOGLE_CLIENT_ID` (`index.html`).
4. Set `CFG.ADMIN_EMAIL` in `api/index.js`. Sign in with that Google account to get the admin view. There is no admin password.

The tables are created on the first request.

## Files

| File | What it is |
|---|---|
| `index.html` | The whole page: sign-in, client page, admin pages, plus the demo mode |
| `api/index.js` | The server: accounts, sessions, approvals, requests, Postgres storage |
| `SECURITY.md` | Every security measure and what is still up to you |
