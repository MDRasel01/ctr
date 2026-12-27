// CTR server: a Vercel Function backed by Neon Postgres. The browser can only call POST /api.
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import pg from 'pg';

export const CFG = {
  ADMIN_EMAIL: 'contactrasel7@gmail.com', // the only admin; signs in with Google only
  GOOGLE_CLIENT_ID: '950235253519-60np2e7pfsp9cev41h1m9u1gc7knja6v.apps.googleusercontent.com',
  SESSION_MS: 6 * 3600e3, IDLE_MS: 30 * 60e3, ADMIN_IDLE_MS: 15 * 60e3,
  MAX_FAILS: 5, LOCK_MS: 15 * 60e3,
  SIGNUPS_PER_HOUR: 20, REQUESTS_PER_HOUR: 30,
};

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (id text PRIMARY KEY, email text UNIQUE NOT NULL, name text NOT NULL, company text NOT NULL DEFAULT '', salt text NOT NULL, hash text NOT NULL, role text NOT NULL, status text NOT NULL, created bigint NOT NULL, start bigint NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS events (id integer PRIMARY KEY, ts bigint NOT NULL, actor text NOT NULL, type text NOT NULL, client text NOT NULL, req text NOT NULL, data text NOT NULL, prev text NOT NULL, hash text NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (key text PRIMARY KEY, uid text NOT NULL, pw text NOT NULL, created bigint NOT NULL, last bigint NOT NULL);
CREATE TABLE IF NOT EXISTS limits (key text PRIMARY KEY, n integer NOT NULL, until bigint NOT NULL);`;

const kdf = promisify(scrypt);
const sha = s => createHash('sha256').update(s).digest('hex');
const rnd = n => randomBytes(n).toString('hex');
const hashPassword = async (p, salt) => (await kdf(String(p), salt, 32, { N: 1 << 15, r: 8, p: 1, maxmem: 64 << 20 })).toString('hex');
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
class UserError extends Error { constructor(m, code = '') { super(m); this.code = code; } }
const fail = (m, code) => { throw new UserError(m, code); };

const str = (v, n) => String(v ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, n);
const normEmail = e => { e = String(e || '').trim().toLowerCase(); return e.length <= 254 && /^[^\s@<>"']+@[^\s@<>"']+\.[a-z]{2,}$/.test(e) ? e : ''; };
const passwordOk = p => typeof p === 'string' && p.length >= 10 && p.length <= 200 && /[A-Za-z]/.test(p) && /\d/.test(p);
const oneOf = (v, l) => l.includes(v) ? v : l[0];
const url = v => { v = str(v, 500); return /^https?:\/\/[^\s<>"']+$/i.test(v) ? v : ''; };
const publicUser = u => ({ id: u.id, name: u.name, email: u.email, company: u.company, role: u.role, start: Number(u.start), google: u.salt === 'google' });
const chainHash = e => sha(e.prev + JSON.stringify([Number(e.id), Number(e.ts), e.actor, e.type, e.client, e.req, e.data]));

export function createApi(pool, verifyFetch = fetch) {
  let ready;
  const init = () => ready ||= tx(db => db.query(SCHEMA)).catch(e => { ready = null; throw e; });
  const rows = async (sql, args, db = pool) => (await db.query(sql, args)).rows;

  // Every write runs under one lock, so the hash chain and the limits cannot race.
  async function tx(fn) {
    const db = await pool.connect();
    try {
      await db.query('BEGIN');
      await db.query('SELECT pg_advisory_xact_lock(4242)');
      const out = await fn(db);
      await db.query('COMMIT');
      return out;
    } catch (e) { await db.query('ROLLBACK').catch(() => {}); throw e; }
    finally { db.release(); }
  }

  async function log(db, actor, type, client, req, data) {
    const [last] = await rows('SELECT id, hash FROM events ORDER BY id DESC LIMIT 1', [], db);
    const e = { id: (last?.id || 0) + 1, ts: Date.now(), actor, type, client: client || '', req: req || '', data: JSON.stringify(data || {}), prev: last?.hash || '0'.repeat(64) };
    await db.query('INSERT INTO events VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)', [e.id, e.ts, e.actor, e.type, e.client, e.req, e.data, e.prev, chainHash(e)]);
  }

  // Counts a try and returns how many there have been in the current window.
  async function hit(key, windowMs, db = pool) {
    const now = Date.now();
    const [r] = await rows(`INSERT INTO limits VALUES ($1, 1, $2) ON CONFLICT (key) DO UPDATE SET
      n = CASE WHEN limits.until < $3 THEN 1 ELSE limits.n + 1 END,
      until = CASE WHEN limits.until < $3 THEN $2 ELSE limits.until END RETURNING n`, [key, now + windowMs, now], db);
    return r.n;
  }

  const byEmail = async (email, db) => (await rows('SELECT * FROM users WHERE email = $1', [email], db))[0];
  const byId = async (id, db) => (await rows('SELECT * FROM users WHERE id = $1', [String(id || '')], db))[0];
  const insertUser = (db, u) => db.query('INSERT INTO users (id,email,name,company,salt,hash,role,status,created,start) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
    [u.id, u.email, u.name, u.company, u.salt, u.hash, u.role, u.status, u.created, u.start]);

  /* ---------- auth ---------- */
  async function startSession(u) {
    if (u.status === 'pending') fail('Your account is waiting for approval.', 'pending');
    if (u.status !== 'approved') fail('This account cannot log in. Contact the developer.', 'blocked');
    const token = rnd(32), now = Date.now();
    await tx(async db => {
      await db.query('DELETE FROM sessions WHERE created < $1', [now - CFG.SESSION_MS]);
      await db.query('INSERT INTO sessions VALUES ($1,$2,$3,$4,$4)', [sha(token), u.id, u.hash.slice(0, 16), now]);
      await log(db, u.id, 'login', u.role === 'client' ? u.id : '', '', {});
    });
    return { token, user: publicUser(u) };
  }

  async function signup(p) {
    const name = str(p.name, 80), company = str(p.company, 120), email = normEmail(p.email), pass = String(p.password || '');
    if (!name) fail('Enter your name.');
    if (!email) fail('Enter a valid email address.');
    if (!passwordOk(pass)) fail('Use at least 10 characters with letters and numbers.');
    if (await hit('signup', 3600e3) > CFG.SIGNUPS_PER_HOUR) fail('Too many sign-ups right now. Try again later.');
    const salt = rnd(16), hash = await hashPassword(pass, salt);
    await tx(async db => {
      if (email === CFG.ADMIN_EMAIL || await byEmail(email, db)) return;
      const id = 'u_' + rnd(8);
      await insertUser(db, { id, email, name, company, salt, hash, role: 'client', status: 'pending', created: Date.now(), start: 0 });
      await log(db, 'system', 'signup', id, '', { name });
    });
    // Same answer whether or not the email exists.
    return { message: 'Thanks. Your account is waiting for approval. You can log in once it is approved.' };
  }

  async function login(p) {
    const email = normEmail(p.email), pass = String(p.password || '').slice(0, 200), key = 'login:' + sha(email || '-');
    const n = await hit(key, CFG.LOCK_MS);
    if (n > CFG.MAX_FAILS) fail('Too many wrong attempts. Try again later.', 'locked');
    const u = email ? await byEmail(email) : null;
    const usable = u && u.salt !== 'google';
    const h = await hashPassword(pass, usable ? u.salt : '00'); // same timing for unknown emails
    if (!usable || !same(h, u.hash)) {
      if (n === CFG.MAX_FAILS) {
        await pool.query('UPDATE limits SET until = $2 WHERE key = $1', [key, Date.now() + CFG.LOCK_MS]);
        if (u) await tx(db => log(db, 'system', 'login_locked', u.role === 'client' ? u.id : '', '', { name: u.name }));
      }
      fail('Email or password is wrong.');
    }
    await pool.query('DELETE FROM limits WHERE key = $1', [key]);
    return startSession(u);
  }

  // Google checks the signature; we check the token was issued for this app.
  async function verifyGoogle(credential) {
    const t = String(credential || ''), bad = 'Google sign-in failed. Please try again.';
    if (t.length > 4096 || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(t)) fail(bad);
    const r = await verifyFetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(t));
    if (!r.ok) fail(bad);
    const c = await r.json(), email = normEmail(c.email);
    if (c.aud !== CFG.GOOGLE_CLIENT_ID || !['https://accounts.google.com', 'accounts.google.com'].includes(c.iss) || Number(c.exp) * 1000 < Date.now()) fail(bad);
    // Google is the authority only for Gmail and Workspace addresses.
    if (!email || String(c.email_verified) !== 'true' || !(email.endsWith('@gmail.com') || c.hd)) fail('Use a Gmail or Google Workspace account.');
    return { email, name: str(c.name, 80) || email.split('@')[0] };
  }

  async function googleLogin(p) {
    const g = await verifyGoogle(p.credential);
    const u = await tx(async db => {
      let user = await byEmail(g.email, db);
      if (!user) {
        const admin = g.email === CFG.ADMIN_EMAIL, now = Date.now();
        if (!admin && await hit('signup', 3600e3, db) > CFG.SIGNUPS_PER_HOUR) fail('Too many sign-ups right now. Try again later.');
        user = { id: 'u_' + rnd(8), email: g.email, name: admin ? 'Admin' : g.name, company: '', salt: 'google', hash: rnd(32), role: admin ? 'admin' : 'client', status: admin ? 'approved' : 'pending', created: now, start: 0 };
        await insertUser(db, user);
        if (!admin) await log(db, 'system', 'signup', user.id, '', { name: user.name });
      } else if (user.salt !== 'google') {
        // Sign-up does not prove who owns an email, but Google does. Drop the old
        // password, so someone who registered another person's email loses access.
        user.salt = 'google'; user.hash = rnd(32);
        await db.query('UPDATE users SET salt = $2, hash = $3 WHERE id = $1', [user.id, user.salt, user.hash]);
        await db.query('DELETE FROM sessions WHERE uid = $1', [user.id]);
        await log(db, user.id, 'password_changed', user.id, '', {});
      }
      return user;
    });
    return startSession(u);
  }

  async function session(token) {
    if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) fail('Please log in.', 'auth');
    const key = sha(token), now = Date.now();
    const [s] = await rows('SELECT * FROM sessions WHERE key = $1', [key]);
    const u = s && await byId(s.uid);
    const idle = u?.role === 'admin' ? CFG.ADMIN_IDLE_MS : CFG.IDLE_MS;
    if (!u || u.status !== 'approved' || u.hash.slice(0, 16) !== s.pw || now - Number(s.last) > idle || now - Number(s.created) > CFG.SESSION_MS) {
      if (s) await pool.query('DELETE FROM sessions WHERE key = $1', [key]);
      fail('Your session ended. Please log in again.', 'auth');
    }
    await pool.query('UPDATE sessions SET last = $2 WHERE key = $1', [key, now]);
    return { key, user: u };
  }

  async function changePassword(s, p) {
    const u = s.user, cur = String(p.current || '').slice(0, 200), next = String(p.next || '');
    if (u.salt === 'google') fail('This account signs in with Google.');
    if (await hit('pw:' + u.id, 3600e3) > 5) fail('Too many tries. Try again in an hour.');
    if (!same(await hashPassword(cur, u.salt), u.hash)) fail('Your current password is wrong.');
    if (!passwordOk(next)) fail('Use at least 10 characters with letters and numbers.');
    if (cur === next) fail('Choose a password you have not used here.');
    const salt = rnd(16), hash = await hashPassword(next, salt);
    await tx(async db => {
      await db.query('UPDATE users SET salt = $2, hash = $3 WHERE id = $1', [u.id, salt, hash]);
      await db.query('DELETE FROM sessions WHERE uid = $1', [u.id]);
      await log(db, u.id, 'password_changed', u.id, '', {});
    });
    return { message: 'Password changed. Please log in again with the new password.' };
  }

  /* ---------- requests, derived from the append-only log ---------- */
  async function derive(db) {
    const events = (await rows('SELECT ts, type, client, req, data FROM events ORDER BY id', [], db)).map(e => ({ ...e, ts: Number(e.ts), data: JSON.parse(e.data) }));
    const reqs = {};
    for (const e of events) {
      const r = reqs[e.req], d = e.data;
      if (e.type === 'req_create') reqs[e.req] = { id: e.req, client: e.client, created: e.ts, status: 'New', title: d.title, body: d.body, type: d.type, pri: d.pri, link: d.link || '', versions: [{ ts: e.ts, title: d.title, body: d.body }] };
      else if (!r) continue;
      else if (e.type === 'req_edit') { r.versions.push({ ts: e.ts, title: d.title, body: d.body }); r.title = d.title; r.body = d.body; r.edited = e.ts; }
      else if (e.type === 'req_withdraw') { r.withdrawn = e.ts; r.status = 'Withdrawn'; }
      else if (e.type === 'status' && !r.withdrawn) { r.status = d.status; r.done = d.status === 'Done' ? e.ts : null; }
    }
    return { events, reqs };
  }
  const requestsFor = (uid, D) => {
    const list = Object.values(D.reqs).filter(r => r.client === uid).sort((a, b) => a.created - b.created);
    list.forEach((r, i) => r.gap = i ? Math.floor((r.created - list[i - 1].created) / 864e5) : null);
    return list;
  };
  const statsOf = rs => { const c = s => rs.filter(r => r.status === s).length; return { total: rs.length, done: c('Done'), progress: c('In progress'), waiting: c('New'), withdrawn: c('Withdrawn') }; };
  const summary = (u, D) => {
    const rs = requestsFor(u.id, D), gaps = rs.filter(r => r.gap !== null).map(r => r.gap), done = rs.filter(r => r.done), start = Number(u.start);
    const sum = gaps.reduce((a, b) => a + b, 0);
    return { id: u.id, name: u.name, email: u.email, company: u.company, status: u.status, start, running: start ? Math.floor((Date.now() - start) / 864e5) : 0, stats: statsOf(rs),
      avg: gaps.length ? sum / gaps.length : 0, max: gaps.length ? Math.max(...gaps) : 0, sumGap: sum,
      turn: done.length ? done.reduce((a, r) => a + (r.done - r.created), 0) / done.length / 864e5 : 0, last: rs.length ? rs[rs.length - 1].created : 0 };
  };

  // Checks and the new log line happen under the same lock. The client id always comes from the session.
  const changeOwn = (s, p, type, data, verb) => tx(async db => {
    const r = requestsFor(s.user.id, await derive(db)).find(x => x.id === String(p.id || ''));
    if (!r) fail('Request not found.');
    if (r.withdrawn || r.status === 'Done') fail(`This request can no longer be ${verb}.`);
    await log(db, s.user.id, type, s.user.id, r.id, data);
    return true;
  });

  const setUser = (s, p, status, from) => tx(async db => {
    const u = await byId(p.id, db);
    if (!u || u.role !== 'client') fail('Client not found.');
    if (!from.includes(u.status)) fail('That change is not possible now.');
    await db.query('UPDATE users SET status = $2, start = CASE WHEN $2 = \'approved\' AND start = 0 THEN $3::bigint ELSE start END WHERE id = $1', [u.id, status, Date.now()]);
    await log(db, s.user.id, 'client_' + status, u.id, '', {});
    return true;
  });

  const logout = async s => { await pool.query('DELETE FROM sessions WHERE key = $1', [s.key]); return true; };
  const shared = { me: s => publicUser(s.user), logout, changePassword };

  const clientActions = {
    ...shared,
    async clientHome(s) { const rs = requestsFor(s.user.id, await derive()); return { user: publicUser(s.user), stats: statsOf(rs), requests: rs.reverse() }; },
    async submitRequest(s, p) {
      const title = str(p.title, 140), body = str(p.body, 4000);
      if (!title || !body) fail('Add a title and a description.');
      if (await hit('req:' + s.user.id, 3600e3) > CFG.REQUESTS_PER_HOUR) fail('Too many requests in one hour. Try again later.');
      const id = 'r_' + rnd(6);
      await tx(db => log(db, s.user.id, 'req_create', s.user.id, id, { title, body, type: oneOf(p.type, ['New feature', 'Change', 'Bug fix', 'Content update']), pri: oneOf(p.pri, ['Normal', 'High', 'Low']), link: url(p.link) }));
      return { id };
    },
    editRequest(s, p) {
      const title = str(p.title, 140), body = str(p.body, 4000);
      if (!title || !body) fail('Add a title and a description.');
      return changeOwn(s, p, 'req_edit', { title, body }, 'edited');
    },
    withdrawRequest: (s, p) => changeOwn(s, p, 'req_withdraw', {}, 'withdrawn'),
  };

  const clientRows = () => rows("SELECT * FROM users WHERE role = 'client' ORDER BY created");
  const adminActions = {
    ...shared,
    async adminHome() {
      const cl = await clientRows(), D = await derive(), all = Object.values(D.reqs), wk = Date.now() - 7 * 864e5;
      const names = Object.fromEntries(cl.map(u => [u.id, u.name])), n = s => cl.filter(u => u.status === s).length;
      return { clients: { approved: n('approved'), pending: n('pending'), blocked: n('blocked') },
        stats: { newWeek: all.filter(r => r.created > wk).length, progress: all.filter(r => r.status === 'In progress').length, waiting: all.filter(r => r.status === 'New').length, editsWeek: D.events.filter(e => e.type === 'req_edit' && e.ts > wk).length },
        latest: all.sort((a, b) => b.created - a.created).slice(0, 8).map(r => ({ id: r.id, client: r.client, clientName: names[r.client] || '', title: r.title, created: r.created, status: r.status })) };
    },
    async adminClients() {
      const cl = await clientRows(), D = await derive();
      return { pending: cl.filter(u => u.status === 'pending').map(u => ({ id: u.id, name: u.name, email: u.email, company: u.company, created: Number(u.created) })),
        clients: cl.filter(u => u.status === 'approved' || u.status === 'blocked').map(u => summary(u, D)) };
    },
    approveClient: (s, p) => setUser(s, p, 'approved', ['pending', 'blocked']),
    rejectClient: (s, p) => setUser(s, p, 'rejected', ['pending']),
    blockClient: (s, p) => setUser(s, p, 'blocked', ['approved']),
    unblockClient: (s, p) => setUser(s, p, 'approved', ['blocked']),
    async adminClient(s, p) {
      const u = await byId(p.id);
      if (!u || u.role !== 'client') fail('Client not found.');
      const D = await derive();
      return { client: summary(u, D), requests: requestsFor(u.id, D).reverse() };
    },
    setStatus: (s, p) => tx(async db => {
      const r = (await derive(db)).reqs[String(p.id || '')];
      if (!r || r.withdrawn) fail('Request not found.');
      await log(db, s.user.id, 'status', r.client, r.id, { status: oneOf(p.status, ['New', 'In progress', 'Done']) });
      return true;
    }),
    async activityLog() {
      const ev = await rows('SELECT * FROM events ORDER BY id');
      const names = Object.fromEntries((await rows('SELECT id, name FROM users')).map(u => [u.id, u.name]));
      let ok = true, prev = '0'.repeat(64);
      for (const e of ev) { if (e.prev !== prev || chainHash(e) !== e.hash) ok = false; prev = e.hash; }
      return { ok, total: ev.length, events: ev.slice(-300).reverse().map(e => { const d = JSON.parse(e.data); return { id: e.id, ts: Number(e.ts), actor: names[e.actor] || e.actor, type: e.type, client: names[e.client] || '', title: d.title || d.name || d.status || '', hash: e.hash.slice(0, 12) }; }) };
    },
  };

  const publicActions = { signup, login, googleLogin };

  return async function api(action, token, payload) {
    try {
      action = String(action || '');
      payload = payload && typeof payload === 'object' ? payload : {};
      await init();
      if (Object.hasOwn(publicActions, action)) return { ok: true, data: await publicActions[action](payload) };
      const s = await session(token);
      const table = s.user.role === 'admin' ? adminActions : clientActions;
      if (!Object.hasOwn(table, action)) fail('Not allowed.');
      return { ok: true, data: await table[action](s, payload) };
    } catch (e) {
      if (e instanceof UserError) return { ok: false, error: e.message, code: e.code };
      console.error(e); // details stay in the server logs
      return { ok: false, error: 'Something went wrong. Please try again.' };
    }
  };
}

let api;
export async function POST(request) {
  const text = await request.text();
  let q = {};
  if (text.length <= 20000) try { q = JSON.parse(text) || {}; } catch {}
  api ||= createApi(new pg.Pool({ connectionString: process.env.DATABASE_URL || process.env.POSTGRES_URL, max: 3 }));
  return Response.json(await api(q.action, q.token, q.payload), { headers: { 'Cache-Control': 'no-store' } });
}
