# CTR — Client requirement tracker

A small tool for freelance web developers to keep every client request in one place, with the real date it came in.

## What it does

- **Dashboard:** every client's start date, how many days the work has been running, number of requests, average gap between requests, and what is still open.
- **Client timeline:** each request in order, with "X days after the previous request" between them. If a client edits a request, v1 and v2 both stay visible. Status (New / In progress / Done) is set by the admin; there is no approval step, so requests go live as soon as they are submitted.
- **Client portal:** a form where the client sends new requests and sees their own history. They can edit or withdraw, but nothing is ever deleted.
- **Activity log:** an append-only list of every change. Each row stores the hash of the previous row, so if an old record is changed the chain check shows "broken".

## Run it

Open `index.html` in a browser. No build step.

Right now data is saved in the browser (localStorage), and the sample data can be reset from the Activity log page. "Copy as CSV for Google Sheets" copies the full log so you can paste it into a sheet.

## Planned: Google Sheets backend

The plan is to host the page with Google Apps Script so every event is written to a Google Sheet automatically:

| Sheet tab | Columns |
|---|---|
| Clients | id, name, project, start_date |
| Events (append-only) | id, timestamp, actor, client, type, request, data, prev_hash, hash |

Rules: timestamps come from the server, the sheet is written only by the script (clients never get sheet access), and edits or withdrawals are new rows, never overwrites.
