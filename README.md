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

Open `index.html` in a browser. Without a server it runs in **demo mode**: data stays in that browser, and the demo logins are shown on the sign-in page.

## Run it for real (Google Sheets + Apps Script)

1. Create a new Google Sheet. Do not share it with anyone.
2. Open **Extensions → Apps Script**.
3. Replace the contents of `Code.gs` with `apps-script/Code.gs` from this repository.
4. Add an HTML file named `Index` (File → New → HTML) and paste the whole `index.html` into it.
5. In **Project settings → Script properties**, add `ADMIN_PASSWORD`: at least 12 characters, with upper case, lower case, a number and a symbol. The admin email is already set to `contactrasel7@gmail.com` (`ADMIN_EMAIL` at the top of `Code.gs`). Never put the password in the code or in GitHub.
6. Select `setup` in the function menu and click **Run**. Allow the permissions. This creates the `Users` and `Events` sheets and your admin account, then deletes `ADMIN_PASSWORD` from the properties.
7. **Deploy → New deployment → Web app**. Execute as: **Me**. Who has access: **Anyone**. Copy the web app link and send it to your clients.

When you update the code later, use **Deploy → Manage deployments → Edit → New version** so the link stays the same.

## Google sign-in (page on Vercel, data in Google Sheets)

Google's button does not work inside the Apps Script page, so host `index.html` on your own domain and let it call Apps Script as an API.

1. In [Google Cloud Console](https://console.cloud.google.com/auth/clients), create an **OAuth client ID** of type **Web application**. Add your site (for example `https://ctr-one.vercel.app`) under **Authorised JavaScript origins**. No redirect URI or client secret is needed. On the **Audience** screen, publish the app so clients other than test users can sign in.
2. Put the client ID in `CFG.GOOGLE_CLIENT_ID` in `Code.gs` and in `CONFIG.GOOGLE_CLIENT_ID` in `index.html`.
3. In Apps Script, run `setup` once more and allow the new permission (connect to an external service).
4. **Deploy → Manage deployments → Edit → New version** (Execute as **Me**, access **Anyone**). Copy the `/exec` link into `CONFIG.API_URL` in `index.html`.

A new Google sign-in still waits for your approval. When an existing client first uses Google, their old password stops working.

## Files

| File | What it is |
|---|---|
| `index.html` | The whole page: sign-in, client page, admin pages, plus the demo mode |
| `apps-script/Code.gs` | The server: accounts, sessions, approvals, requests, Google Sheets storage |
| `SECURITY.md` | Every security measure and what is still up to you |
