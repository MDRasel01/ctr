/**
 * CTR — Client requirement tracker: secure Google Apps Script backend.
 *
 * Deploy: Extensions > Apps Script from a NEW, unshared Google Sheet.
 * See README.md and SECURITY.md in the repository for the full setup.
 *
 * Every function whose name ends with "_" is private: Apps Script does not
 * let the browser call it. The browser can call only doGet() and api().
 */

const CFG = {
  APP_NAME: 'CTR — Client requirement tracker',
  GOOGLE_CLIENT_ID: '950235253519-60np2e7pfsp9cev41h1m9u1gc7knja6v.apps.googleusercontent.com',         // same value as CONFIG.GOOGLE_CLIENT_ID in index.html
  SESSION_SECONDS: 6 * 60 * 60,   // hard session limit (CacheService max is 6 h)
  IDLE_SECONDS: 30 * 60,          // log out after 30 min without activity
  MAX_FAILS: 5,                   // wrong passwords before lockout
  LOCK_SECONDS: 15 * 60,          // lockout length
  SIGNUPS_PER_HOUR: 20,           // global sign-up limit (spam protection)
  REQUESTS_PER_HOUR: 30,          // per client
  PBKDF2_ITER: 3000,              // password hashing work factor
  MIN_PASSWORD: 10,
  // Admin: the only admin account, with stricter rules than clients.
  ADMIN_EMAIL: 'contactrasel7@gmail.com',
  ADMIN_MIN_PASSWORD: 12,         // plus upper case, lower case, number and symbol
  ADMIN_MAX_FAILS: 3,             // wrong passwords before the admin login locks
  ADMIN_LOCK_SECONDS: 60 * 60,    // 1 hour
  ADMIN_IDLE_SECONDS: 15 * 60     // admin is logged out after 15 min without activity
};

const SHEETS = {
  Users: ['id', 'email', 'name', 'company', 'salt', 'hash', 'role', 'status', 'created', 'start'],
  Events: ['id', 'ts', 'actor', 'type', 'client', 'req', 'data', 'prev', 'hash']
};

/* ---------- Web app entry ---------- */

function doGet() {
  return HtmlService.createHtmlOutputFromFile('Index')
    .setTitle(CFG.APP_NAME)
    .addMetaTag('viewport', 'width=device-width, initial-scale=1')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.DEFAULT); // no framing by other sites (clickjacking)
}

/** JSON API for the page hosted on your own domain (for example Vercel). Same rules as api(). */
function doPost(e) {
  let q = {};
  try { q = JSON.parse(e.postData.contents) || {}; } catch (x) {}
  return ContentService.createTextOutput(JSON.stringify(api(q.action, q.token, q.payload))).setMimeType(ContentService.MimeType.JSON);
}

/**
 * One-time setup. Before running it, add one Script property
 * (Project settings > Script properties): ADMIN_PASSWORD.
 * The admin email is CFG.ADMIN_EMAIL above.
 * It creates the sheets, a random pepper and the admin account, then deletes
 * ADMIN_PASSWORD. Running it again does nothing once an admin exists, so it
 * is harmless even if someone calls it.
 */
function setup() {
  const props = PropertiesService.getScriptProperties();
  ensureSheets_();
  if (!props.getProperty('PEPPER')) props.setProperty('PEPPER', randomHex_(32));
  if (findUsers_(function (u) { return u.role === 'admin'; }).length) return 'Admin already exists.';
  const email = normEmail_(CFG.ADMIN_EMAIL);
  const pass = props.getProperty('ADMIN_PASSWORD') || '';
  if (!email) throw new Error('Set CFG.ADMIN_EMAIL to a valid email.');
  if (!adminPasswordOk_(pass)) throw new Error('ADMIN_PASSWORD must be at least ' + CFG.ADMIN_MIN_PASSWORD + ' characters with upper case, lower case, a number and a symbol, and not the demo password.');
  if (findUserByEmail_(email)) throw new Error('A client account already uses the admin email. Delete that row in Users first.');
  const salt = randomHex_(16);
  appendRow_('Users', {
    id: 'u_' + randomHex_(8), email: email, name: 'Admin', company: '', salt: salt,
    hash: hashPassword_(pass, salt), role: 'admin', status: 'approved', created: Date.now(), start: ''
  });
  props.deleteProperty('ADMIN_PASSWORD');
  return 'Admin created.';
}

/* ---------- The only callable API ---------- */

const PUBLIC_ACTIONS = { signup: signup_, login: login_, googleLogin: googleLogin_ };
const CLIENT_ACTIONS = { me: me_, logout: logout_, changePassword: changePassword_, clientHome: clientHome_, submitRequest: submitRequest_, editRequest: editRequest_, withdrawRequest: withdrawRequest_ };
const ADMIN_ACTIONS = { me: me_, logout: logout_, changePassword: changePassword_, adminHome: adminHome_, adminClients: adminClients_, approveClient: approveClient_, rejectClient: rejectClient_, blockClient: blockClient_, unblockClient: unblockClient_, adminClient: adminClient_, setStatus: setStatus_, activityLog: activityLog_ };

function api(action, token, payload) {
  try {
    action = String(action || '');
    payload = (payload && typeof payload === 'object') ? payload : {};
    if (Object.prototype.hasOwnProperty.call(PUBLIC_ACTIONS, action)) return { ok: true, data: PUBLIC_ACTIONS[action](payload) };
    const s = requireSession_(token);
    const table = s.user.role === 'admin' ? ADMIN_ACTIONS : CLIENT_ACTIONS;
    if (!Object.prototype.hasOwnProperty.call(table, action)) throw userError_('Not allowed.');
    return { ok: true, data: table[action](s, payload) };
  } catch (e) {
    if (e && e.userMessage) return { ok: false, error: e.userMessage, code: e.code || '' };
    console.error(e);                       // details stay in the owner's logs
    return { ok: false, error: 'Something went wrong. Please try again.' };
  }
}

/* ---------- Auth ---------- */

function signup_(p) {
  const name = str_(p.name, 80), company = str_(p.company, 120), email = normEmail_(p.email), pass = String(p.password || '');
  if (!name) throw userError_('Enter your name.');
  if (!email) throw userError_('Enter a valid email address.');
  if (!passwordOk_(pass)) throw userError_('Use at least ' + CFG.MIN_PASSWORD + ' characters with letters and numbers.');
  rateLimit_('signup:global', CFG.SIGNUPS_PER_HOUR, 3600, 'Too many sign-ups right now. Try again later.');
  return withLock_(function () {
    if (email !== normEmail_(CFG.ADMIN_EMAIL) && !findUserByEmail_(email)) {
      const salt = randomHex_(16);
      const u = { id: 'u_' + randomHex_(8), email: email, name: name, company: company, salt: salt, hash: hashPassword_(pass, salt), role: 'client', status: 'pending', created: Date.now(), start: '' };
      appendRow_('Users', u);
      logEvent_('system', 'signup', u.id, '', { name: name });
    }
    // Same answer whether or not the email exists, so nobody can test which emails are registered.
    return { message: 'Thanks. Your account is waiting for approval. You can log in once it is approved.' };
  });
}

function login_(p) {
  const email = normEmail_(p.email), pass = String(p.password || '');
  const isAdmin = email && email === normEmail_(CFG.ADMIN_EMAIL);
  const maxFails = isAdmin ? CFG.ADMIN_MAX_FAILS : CFG.MAX_FAILS, lockFor = isAdmin ? CFG.ADMIN_LOCK_SECONDS : CFG.LOCK_SECONDS;
  const cache = CacheService.getScriptCache(), key = 'fail:' + sha256Hex_(email || '-');
  if (cache.get('lock:' + key)) throw userError_('Too many wrong attempts. Try again later.', 'locked');
  const u = email ? findUserByEmail_(email) : null;
  // Hash even when the user doesn't exist, so response time doesn't reveal it.
  const ok = u ? safeEqual_(hashPassword_(pass, u.salt), u.hash) : (hashPassword_(pass, '00') && false);
  if (!ok) {
    const n = Number(cache.get(key) || 0) + 1;
    cache.put(key, String(n), lockFor);
    if (n >= maxFails) {
      cache.put('lock:' + key, '1', lockFor);
      if (u) withLock_(function () { logEvent_('system', 'login_locked', u.role === 'client' ? u.id : '', '', { name: u.name }); });
    }
    throw userError_('Email or password is wrong.');
  }
  cache.remove(key);
  return startSession_(u);
}

/* Sign in with Google. A new email becomes a pending client, so your approval is still needed. */
function googleLogin_(p) {
  const g = verifyGoogle_(p.credential);
  const u = withLock_(function () {
    let user = findUserByEmail_(g.email);
    if (!user) {
      if (g.email === normEmail_(CFG.ADMIN_EMAIL)) throw userError_('Run setup() first to create the admin account.');
      rateLimit_('signup:global', CFG.SIGNUPS_PER_HOUR, 3600, 'Too many sign-ups right now. Try again later.');
      user = { id: 'u_' + randomHex_(8), email: g.email, name: g.name, company: '', salt: 'google', hash: randomHex_(32), role: 'client', status: 'pending', created: Date.now(), start: '' };
      appendRow_('Users', user);
      logEvent_('system', 'signup', user.id, '', { name: user.name });
    } else if (user.role === 'client' && user.salt !== 'google') {
      // Sign-up does not prove who owns an email, but Google does. Drop the old
      // password, so someone who registered another person's email loses access.
      user.salt = 'google';
      user.hash = randomHex_(32);
      setUserFields_(user.id, { salt: user.salt, hash: user.hash });
      logEvent_(user.id, 'password_changed', user.id, '', {});
    }
    return user;
  });
  return startSession_(u);
}

function verifyGoogle_(credential) {
  const t = String(credential || ''), fail = 'Google sign-in failed. Please try again.';
  if (!CFG.GOOGLE_CLIENT_ID || t.length > 4096 || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(t)) throw userError_(fail);
  // Google checks the signature; we check that the token was issued for this app.
  const r = UrlFetchApp.fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(t), { muteHttpExceptions: true });
  if (r.getResponseCode() !== 200) throw userError_(fail);
  const c = parse_(r.getContentText()), email = normEmail_(c.email);
  if (c.aud !== CFG.GOOGLE_CLIENT_ID || (c.iss !== 'https://accounts.google.com' && c.iss !== 'accounts.google.com') || Number(c.exp) * 1000 < Date.now()) throw userError_(fail);
  // Google is the authority only for Gmail and Google Workspace addresses.
  if (!email || String(c.email_verified) !== 'true' || !(/@gmail\.com$/.test(email) || c.hd)) throw userError_('Use a Gmail or Google Workspace account.');
  return { email: email, name: str_(c.name, 80) || email.split('@')[0] };
}

function startSession_(u) {
  const cache = CacheService.getScriptCache();
  if (u.status === 'pending') throw userError_('Your account is waiting for approval.', 'pending');
  if (u.status !== 'approved') throw userError_('This account cannot log in. Contact the developer.', 'blocked');
  const token = randomHex_(32);
  const now = Date.now();
  cache.put('sess:' + sha256Hex_(token), JSON.stringify({ uid: u.id, role: u.role, pw: String(u.hash).slice(0, 16), created: now, last: now }), CFG.SESSION_SECONDS);
  withLock_(function () { logEvent_(u.id, 'login', u.role === 'client' ? u.id : '', '', {}); });
  return { token: token, user: publicUser_(u) };
}

function requireSession_(token) {
  if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) throw userError_('Please log in.', 'auth');
  const cache = CacheService.getScriptCache(), key = 'sess:' + sha256Hex_(token);
  const raw = cache.get(key);
  if (!raw) throw userError_('Your session ended. Please log in again.', 'auth');
  const s = JSON.parse(raw), now = Date.now();
  const idle = s.role === 'admin' ? CFG.ADMIN_IDLE_SECONDS : CFG.IDLE_SECONDS;
  if (now - s.last > idle * 1000 || now - s.created > CFG.SESSION_SECONDS * 1000) { cache.remove(key); throw userError_('Your session ended. Please log in again.', 'auth'); }
  const u = findUserById_(s.uid);
  // A password change ends every older session, because pw no longer matches.
  if (!u || u.status !== 'approved' || u.role !== s.role || String(u.hash).slice(0, 16) !== s.pw) { cache.remove(key); throw userError_('This account cannot log in.', 'auth'); }
  s.last = now;
  cache.put(key, JSON.stringify(s), Math.max(60, Math.floor((s.created + CFG.SESSION_SECONDS * 1000 - now) / 1000)));
  return { key: key, user: u };
}

function me_(s) { return publicUser_(s.user); }

function changePassword_(s, p) {
  const u = s.user, cur = String(p.current || ''), next = String(p.next || '');
  rateLimit_('pw:' + u.id, 5, 3600, 'Too many tries. Try again in an hour.');
  if (!safeEqual_(hashPassword_(cur, u.salt), u.hash)) throw userError_('Your current password is wrong.');
  const okNew = u.role === 'admin' ? adminPasswordOk_(next) : passwordOk_(next);
  if (!okNew) throw userError_(u.role === 'admin' ? 'Use at least ' + CFG.ADMIN_MIN_PASSWORD + ' characters with upper case, lower case, a number and a symbol.' : 'Use at least ' + CFG.MIN_PASSWORD + ' characters with letters and numbers.');
  if (cur === next) throw userError_('Choose a password you have not used here.');
  return withLock_(function () {
    const sh = sheet_('Users'), rows = sh.getDataRange().getValues(), h = rows[0];
    for (let i = 1; i < rows.length; i++) if (rows[i][0] === u.id) {
      const salt = randomHex_(16), hash = hashPassword_(next, salt);
      sh.getRange(i + 1, h.indexOf('salt') + 1).setValue(salt);
      sh.getRange(i + 1, h.indexOf('hash') + 1).setValue(hash);
      logEvent_(u.id, 'password_changed', u.role === 'client' ? u.id : '', '', {});
      CacheService.getScriptCache().remove(s.key);
      return { message: 'Password changed. Please log in again with the new password.' };
    }
    throw userError_('Account not found.');
  });
}
function logout_(s) { CacheService.getScriptCache().remove(s.key); return true; }

/* ---------- Client ---------- */

function clientHome_(s) {
  const u = s.user, reqs = requestsFor_(u.id);
  return { user: publicUser_(u), stats: statsOf_(reqs), requests: reqs.slice().reverse() };
}

function submitRequest_(s, p) {
  const title = str_(p.title, 140), body = str_(p.body, 4000), link = url_(p.link);
  const type = oneOf_(p.type, ['New feature', 'Change', 'Bug fix', 'Content update']);
  const pri = oneOf_(p.pri, ['Normal', 'High', 'Low']);
  if (!title || !body) throw userError_('Add a title and a description.');
  rateLimit_('req:' + s.user.id, CFG.REQUESTS_PER_HOUR, 3600, 'Too many requests in one hour. Try again later.');
  return withLock_(function () {
    const id = 'r_' + randomHex_(6);
    logEvent_(s.user.id, 'req_create', s.user.id, id, { title: title, body: body, type: type, pri: pri, link: link });
    return { id: id };
  });
}

function editRequest_(s, p) {
  const r = ownRequest_(s, p.id), title = str_(p.title, 140), body = str_(p.body, 4000);
  if (!title || !body) throw userError_('Add a title and a description.');
  if (r.withdrawn || r.status === 'Done') throw userError_('This request can no longer be edited.');
  return withLock_(function () { logEvent_(s.user.id, 'req_edit', s.user.id, r.id, { title: title, body: body }); return true; });
}

function withdrawRequest_(s, p) {
  const r = ownRequest_(s, p.id);
  if (r.withdrawn || r.status === 'Done') throw userError_('This request can no longer be withdrawn.');
  return withLock_(function () { logEvent_(s.user.id, 'req_withdraw', s.user.id, r.id, {}); return true; });
}

function ownRequest_(s, id) {
  // The client id always comes from the session, never from the browser.
  const r = requestsFor_(s.user.id).filter(function (x) { return x.id === String(id || ''); })[0];
  if (!r) throw userError_('Request not found.');
  return r;
}

/* ---------- Admin ---------- */

function adminHome_() {
  const users = readAll_('Users').filter(function (u) { return u.role === 'client'; });
  const D = derive_(), all = Object.keys(D.reqs).map(function (k) { return D.reqs[k]; });
  const wk = Date.now() - 7 * 864e5, names = nameMap_(users);
  return {
    clients: { approved: users.filter(isStatus_('approved')).length, pending: users.filter(isStatus_('pending')).length, blocked: users.filter(isStatus_('blocked')).length },
    stats: {
      newWeek: all.filter(function (r) { return r.created > wk; }).length,
      progress: all.filter(function (r) { return r.status === 'In progress'; }).length,
      waiting: all.filter(function (r) { return r.status === 'New'; }).length,
      editsWeek: D.events.filter(function (e) { return e.type === 'req_edit' && e.ts > wk; }).length
    },
    latest: all.sort(function (a, b) { return b.created - a.created; }).slice(0, 8).map(function (r) { return { id: r.id, client: r.client, clientName: names[r.client] || '', title: r.title, created: r.created, status: r.status }; })
  };
}

function adminClients_() {
  const users = readAll_('Users').filter(function (u) { return u.role === 'client'; }), D = derive_();
  return {
    pending: users.filter(isStatus_('pending')).map(function (u) { return { id: u.id, name: u.name, email: u.email, company: u.company, created: Number(u.created) }; }),
    clients: users.filter(function (u) { return u.status === 'approved' || u.status === 'blocked'; }).map(function (u) { return clientSummary_(u, D); })
  };
}

function approveClient_(s, p) { return setUserStatus_(s, p.id, 'approved', ['pending', 'blocked']); }
function rejectClient_(s, p) { return setUserStatus_(s, p.id, 'rejected', ['pending']); }
function blockClient_(s, p) { return setUserStatus_(s, p.id, 'blocked', ['approved']); }
function unblockClient_(s, p) { return setUserStatus_(s, p.id, 'approved', ['blocked']); }

function setUserStatus_(s, id, status, from) {
  return withLock_(function () {
    const sh = sheet_('Users'), rows = sh.getDataRange().getValues(), h = rows[0];
    for (let i = 1; i < rows.length; i++) {
      if (rows[i][0] === String(id) && rows[i][h.indexOf('role')] === 'client') {
        if (from.indexOf(rows[i][h.indexOf('status')]) < 0) throw userError_('That change is not possible now.');
        sh.getRange(i + 1, h.indexOf('status') + 1).setValue(status);
        if (status === 'approved' && !rows[i][h.indexOf('start')]) sh.getRange(i + 1, h.indexOf('start') + 1).setValue(Date.now());
        logEvent_(s.user.id, 'client_' + status, String(id), '', {});
        return true;
      }
    }
    throw userError_('Client not found.');
  });
}

function adminClient_(s, p) {
  const u = findUserById_(p.id);
  if (!u || u.role !== 'client') throw userError_('Client not found.');
  const D = derive_();
  return { client: clientSummary_(u, D), requests: requestsFor_(u.id, D).slice().reverse() };
}

function setStatus_(s, p) {
  const status = oneOf_(p.status, ['New', 'In progress', 'Done']);
  const D = derive_(), r = D.reqs[String(p.id || '')];
  if (!r || r.withdrawn) throw userError_('Request not found.');
  return withLock_(function () { logEvent_(s.user.id, 'status', r.client, r.id, { status: status }); return true; });
}

function activityLog_() {
  const ev = readAll_('Events'), names = nameMap_(readAll_('Users'));
  let ok = true, prev = '0'.repeat(64);
  ev.forEach(function (e) { if (ok && (e.prev !== prev || chainHash_(e) !== e.hash)) ok = false; prev = e.hash; });
  return { ok: ok, total: ev.length, events: ev.slice(-300).reverse().map(function (e) {
    const d = parse_(e.data);
    return { id: Number(e.id), ts: Number(e.ts), actor: names[e.actor] || e.actor, type: e.type, client: names[e.client] || '', title: d.title || d.name || d.status || '', hash: String(e.hash).slice(0, 12) };
  }) };
}

/* ---------- Requests, derived from the append-only log ---------- */

function derive_() {
  const events = readAll_('Events').map(function (e) { return { ts: Number(e.ts), type: e.type, client: e.client, req: e.req, data: parse_(e.data) }; });
  const reqs = {};
  events.forEach(function (e) {
    const r = reqs[e.req];
    if (e.type === 'req_create') reqs[e.req] = { id: e.req, client: e.client, created: e.ts, status: 'New', title: e.data.title, body: e.data.body, type: e.data.type, pri: e.data.pri, link: e.data.link || '', versions: [{ ts: e.ts, title: e.data.title, body: e.data.body }] };
    else if (!r) return;
    else if (e.type === 'req_edit') { r.versions.push({ ts: e.ts, title: e.data.title, body: e.data.body }); r.title = e.data.title; r.body = e.data.body; r.edited = e.ts; }
    else if (e.type === 'req_withdraw') { r.withdrawn = e.ts; r.status = 'Withdrawn'; }
    else if (e.type === 'status' && !r.withdrawn) { r.status = e.data.status; r.done = e.data.status === 'Done' ? e.ts : null; }
  });
  return { events: events, reqs: reqs };
}

function requestsFor_(uid, D) {
  D = D || derive_();
  const list = Object.keys(D.reqs).map(function (k) { return D.reqs[k]; }).filter(function (r) { return r.client === uid; }).sort(function (a, b) { return a.created - b.created; });
  list.forEach(function (r, i) { r.gap = i ? Math.floor((r.created - list[i - 1].created) / 864e5) : null; });
  return list;
}

function statsOf_(reqs) {
  const c = function (s) { return reqs.filter(function (r) { return r.status === s; }).length; };
  return { total: reqs.length, done: c('Done'), progress: c('In progress'), waiting: c('New'), withdrawn: c('Withdrawn') };
}

function clientSummary_(u, D) {
  const reqs = requestsFor_(u.id, D), gaps = reqs.filter(function (r) { return r.gap !== null; }).map(function (r) { return r.gap; });
  const done = reqs.filter(function (r) { return r.done; });
  const start = Number(u.start) || 0;
  return {
    id: u.id, name: u.name, email: u.email, company: u.company, status: u.status, start: start,
    running: start ? Math.floor((Date.now() - start) / 864e5) : 0,
    stats: statsOf_(reqs),
    avg: gaps.length ? gaps.reduce(function (a, b) { return a + b; }, 0) / gaps.length : 0,
    max: gaps.length ? Math.max.apply(null, gaps) : 0,
    sumGap: gaps.reduce(function (a, b) { return a + b; }, 0),
    turn: done.length ? done.reduce(function (a, r) { return a + (r.done - r.created); }, 0) / done.length / 864e5 : 0,
    last: reqs.length ? reqs[reqs.length - 1].created : 0
  };
}

/* ---------- Storage ---------- */

function ensureSheets_() {
  const ss = SpreadsheetApp.getActive();
  Object.keys(SHEETS).forEach(function (n) {
    let sh = ss.getSheetByName(n);
    if (!sh) { sh = ss.insertSheet(n); sh.appendRow(SHEETS[n]); sh.setFrozenRows(1); }
    sh.getRange(1, 1, sh.getMaxRows(), SHEETS[n].length).setNumberFormat('@'); // plain text: hashes and ids are never turned into numbers
    if (n === 'Events') sh.protect().setWarningOnly(true).setDescription('Append-only log. Do not edit.');
  });
}
function sheet_(n) { const sh = SpreadsheetApp.getActive().getSheetByName(n); if (!sh) throw new Error('Run setup() first.'); return sh; }
function readAll_(n) {
  const v = sheet_(n).getDataRange().getValues(), h = v.shift();
  return v.map(function (row) { const o = {}; h.forEach(function (k, i) { o[k] = typeof row[i] === 'string' ? unsafe_(row[i]) : row[i]; }); return o; });
}
function appendRow_(n, obj) { sheet_(n).appendRow(SHEETS[n].map(function (k) { return safeCell_(obj[k]); })); }
function setUserFields_(id, fields) {
  const sh = sheet_('Users'), rows = sh.getDataRange().getValues(), h = rows[0];
  for (let i = 1; i < rows.length; i++) if (rows[i][0] === id) {
    Object.keys(fields).forEach(function (k) { sh.getRange(i + 1, h.indexOf(k) + 1).setValue(fields[k]); });
    return;
  }
}
function findUsers_(fn) { return readAll_('Users').filter(fn); }
function findUserByEmail_(email) { return findUsers_(function (u) { return u.email === email; })[0] || null; }
function findUserById_(id) { return findUsers_(function (u) { return u.id === String(id || ''); })[0] || null; }
function nameMap_(users) { const m = {}; users.forEach(function (u) { m[u.id] = u.name; }); return m; }
function isStatus_(s) { return function (u) { return u.status === s; }; }

function logEvent_(actor, type, client, req, data) {
  const sh = sheet_('Events'), last = sh.getLastRow();
  const prev = last > 1 ? String(sh.getRange(last, SHEETS.Events.indexOf('hash') + 1).getValue()) : '0'.repeat(64);
  const e = { id: last, ts: Date.now(), actor: actor, type: type, client: client || '', req: req || '', data: JSON.stringify(data || {}), prev: prev };
  e.hash = chainHash_(e);
  appendRow_('Events', e);
}
function chainHash_(e) { return sha256Hex_(String(e.prev) + JSON.stringify([Number(e.id), Number(e.ts), e.actor, e.type, e.client, e.req, String(e.data)])); }

/* ---------- Security helpers ---------- */

function withLock_(fn) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(10000)) throw userError_('Busy, please try again.');
  try { return fn(); } finally { lock.releaseLock(); }
}

function rateLimit_(key, max, seconds, msg) {
  const c = CacheService.getScriptCache(), k = 'rl:' + key, n = Number(c.get(k) || 0) + 1;
  if (n > max) throw userError_(msg);
  c.put(k, String(n), seconds);
}

function hashPassword_(pass, salt) {
  // PBKDF2-HMAC-SHA256 with a per-user salt and a secret pepper kept in Script properties.
  const pepper = PropertiesService.getScriptProperties().getProperty('PEPPER') || '';
  const key = Utilities.newBlob(String(pass) + pepper).getBytes();
  let u = Utilities.computeHmacSignature(Utilities.MacAlgorithm.HMAC_SHA_256, Utilities.newBlob(String(salt)).getBytes().concat([0, 0, 0, 1]), key);
  const t = u.slice();
  for (let i = 1; i < CFG.PBKDF2_ITER; i++) {
    u = Utilities.computeHmacSignature(Utilities.MacAlgorithm.HMAC_SHA_256, u, key);
    for (let j = 0; j < t.length; j++) t[j] ^= u[j];
  }
  return toHex_(t);
}

function safeEqual_(a, b) {
  a = String(a); b = String(b);
  let d = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) d |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return d === 0;
}

function adminPasswordOk_(p) { return typeof p === 'string' && p.length >= CFG.ADMIN_MIN_PASSWORD && p.length <= 200 && /[a-z]/.test(p) && /[A-Z]/.test(p) && /\d/.test(p) && /[^A-Za-z0-9]/.test(p) && p !== 'Admin-demo-2026'; }
function passwordOk_(p) { return typeof p === 'string' && p.length >= CFG.MIN_PASSWORD && p.length <= 200 && /[A-Za-z]/.test(p) && /\d/.test(p); }
function normEmail_(e) { e = String(e || '').trim().toLowerCase(); return e.length <= 254 && /^[^\s@<>"']+@[^\s@<>"']+\.[a-z]{2,}$/.test(e) ? e : ''; }
function str_(v, max) { return String(v == null ? '' : v).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, max); }
function oneOf_(v, list) { return list.indexOf(v) >= 0 ? v : list[0]; }
function url_(v) { v = str_(v, 500); return /^https?:\/\/[^\s<>"']+$/i.test(v) ? v : ''; }
function safeCell_(v) { v = v == null ? '' : v; return typeof v === 'string' && /^[=+\-@\t\r]/.test(v) ? "'" + v : v; } // stops formula injection in Sheets
function unsafe_(v) { return v; }
function parse_(s) { try { return JSON.parse(s) || {}; } catch (e) { return {}; } }
function publicUser_(u) { return { id: u.id, name: u.name, email: u.email, company: u.company, role: u.role, start: Number(u.start) || 0, google: u.salt === 'google' }; }
function userError_(msg, code) { const e = new Error(msg); e.userMessage = msg; e.code = code; return e; }
function randomHex_(bytes) { let s = ''; while (s.length < bytes * 2) s += sha256Hex_(Utilities.getUuid() + Math.random() + Date.now()); return s.slice(0, bytes * 2); }
function sha256Hex_(s) { return toHex_(Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, String(s), Utilities.Charset.UTF_8)); }
function toHex_(bytes) { return bytes.map(function (b) { return ('0' + (b & 0xff).toString(16)).slice(-2); }).join(''); }
