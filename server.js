'use strict';
/* 2-player race server: HTTP (health + email OTP login) + WebSocket rooms */
const http = require('http');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.TOKEN_SECRET || '';
if (SECRET.length < 16) { console.error('FATAL: TOKEN_SECRET env var (min 16 chars) is required'); process.exit(1); }
const PROVIDER = (process.env.EMAIL_PROVIDER || '').toLowerCase(); // brevo | resend | smtp
const MAIL_FROM = process.env.MAIL_FROM || '';
const ALLOW_ANY_EMAIL = process.env.ALLOW_ANY_EMAIL === '1';
const DEV_LOG_CODES = process.env.DEV_LOG_CODES === '1'; // testing only: prints codes in logs
const CODE_TTL = 10 * 60 * 1000, MAX_TRIES = 5, TOKEN_TTL = 365 * 24 * 3600 * 1000;
const HOUR = 3600 * 1000;
const IP_REQ = +(process.env.IP_REQ_PER_HOUR || 300), IP_VER = +(process.env.IP_VERIFY_PER_HOUR || 600);

/* ---------- helpers ---------- */
const b64 = b => Buffer.from(b).toString('base64url');
const hmac = s => crypto.createHmac('sha256', SECRET).update(s).digest();
function signToken(email) {
  const p = b64(JSON.stringify({ e: email, x: Date.now() + TOKEN_TTL }));
  return p + '.' + b64(hmac(p));
}
function checkToken(t) {
  if (typeof t !== 'string') return null;
  const [p, s] = t.split('.');
  if (!p || !s) return null;
  const good = hmac(p), got = Buffer.from(s, 'base64url');
  if (good.length !== got.length || !crypto.timingSafeEqual(good, got)) return null;
  try { const o = JSON.parse(Buffer.from(p, 'base64url')); return o.x > Date.now() ? o.e : null; } catch (e) { return null; }
}
const codeHash = (email, code) => hmac('otp|' + email + '|' + code);
function normEmail(e) {
  if (typeof e !== 'string') return null;
  e = e.trim().toLowerCase();
  if (e.length > 100 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) return null;
  if (!ALLOW_ANY_EMAIL && !/@(gmail\.com|googlemail\.com)$/.test(e)) return null;
  return e;
}
/* simple sliding-window rate limit: returns true if allowed */
const buckets = new Map();
function allow(key, max, windowMs) {
  const now = Date.now();
  const arr = (buckets.get(key) || []).filter(t => now - t < windowMs);
  if (arr.length >= max) { buckets.set(key, arr); return false; }
  arr.push(now); buckets.set(key, arr); return true;
}
const ipOf = req => ((req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '?';

/* ---------- email sending ---------- */
async function sendMail(to, code) {
  const subject = 'তোমার গেমের কোড: ' + code;
  const html = '<div style="font-family:sans-serif"><h2>🏁 Platformer Race</h2><p>তোমার লগইন কোড:</p>' +
    '<p style="font-size:32px;letter-spacing:6px;font-weight:bold">' + code + '</p><p>১০ মিনিটের মধ্যে ব্যবহার করো। তুমি না চাইলে এই ইমেইল ইগনোর করো।</p></div>';
  if (PROVIDER === 'brevo') {
    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST', headers: { 'api-key': process.env.BREVO_API_KEY || '', 'content-type': 'application/json' },
      body: JSON.stringify({ sender: { name: 'Platformer Race', email: MAIL_FROM }, to: [{ email: to }], subject, htmlContent: html })
    });
    if (!r.ok) throw new Error('brevo ' + r.status + ' ' + (await r.text()).slice(0, 200));
  } else if (PROVIDER === 'resend') {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST', headers: { Authorization: 'Bearer ' + (process.env.RESEND_API_KEY || ''), 'content-type': 'application/json' },
      body: JSON.stringify({ from: MAIL_FROM, to: [to], subject, html })
    });
    if (!r.ok) throw new Error('resend ' + r.status + ' ' + (await r.text()).slice(0, 200));
  } else if (PROVIDER === 'smtp') {
    const nm = require('nodemailer');
    const tr = nm.createTransport({ host: process.env.SMTP_HOST || 'smtp.gmail.com', port: +(process.env.SMTP_PORT || 465),
      secure: (process.env.SMTP_PORT || '465') === '465', auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
    await tr.sendMail({ from: MAIL_FROM || process.env.SMTP_USER, to, subject, html });
  } else if (DEV_LOG_CODES) {
    console.log('[DEV] code for', to, '=', code);
  } else throw new Error('no email provider configured');
}

/* ---------- OTP store ---------- */
const otps = new Map(); // email -> {h, exp, tries}
async function authRequest(body, ip) {
  const email = normEmail(body.email);
  if (!email) return [400, { error: 'bad_email' }];
  if (!allow('ip-req|' + ip, IP_REQ, HOUR) || !allow('em-hr|' + email, 5, HOUR)) return [429, { error: 'rate' }];
  const prev = otps.get(email);
  if (prev && Date.now() - prev.at < 60 * 1000) return [429, { error: 'rate' }]; // 1 code / minute
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  try { await sendMail(email, code); } catch (e) { console.error('mail error:', e.message); return [502, { error: 'mail_fail' }]; }
  otps.set(email, { h: codeHash(email, code), exp: Date.now() + CODE_TTL, tries: 0, at: Date.now() });
  return [200, { ok: true }];
}
function authVerify(body, ip) {
  const email = normEmail(body.email), code = String(body.code || '').trim();
  if (!email || !/^\d{6}$/.test(code)) return [400, { error: 'bad_code' }];
  if (!allow('ip-ver|' + ip, IP_VER, HOUR)) return [429, { error: 'rate' }];
  const o = otps.get(email);
  if (!o) return [400, { error: 'no_code' }];
  if (Date.now() > o.exp) { otps.delete(email); return [400, { error: 'expired' }]; }
  if (o.tries >= MAX_TRIES) { otps.delete(email); return [400, { error: 'too_many' }]; }
  o.tries++;
  const h = codeHash(email, code);
  if (!crypto.timingSafeEqual(h, o.h)) {
    if (o.tries >= MAX_TRIES) { otps.delete(email); return [400, { error: 'too_many' }]; }
    return [400, { error: 'bad_code', left: MAX_TRIES - o.tries }];
  }
  otps.delete(email);
  return [200, { token: signToken(email), email }];
}

/* ---------- HTTP ---------- */
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' };
const rooms = new Map(); // name -> Map(id -> client)
const server = http.createServer((req, res) => {
  const send = (code, obj) => { res.writeHead(code, Object.assign({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, CORS)); res.end(JSON.stringify(obj)); };
  const path = (req.url || '').split('?')[0];
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
  if (path === '/health' || path === '/') return send(200, { ok: true, rooms: rooms.size, players: wss.clients.size, t: Date.now() });
  if (req.method === 'POST' && (path === '/auth/request' || path === '/auth/verify')) {
    let data = '', big = false;
    req.on('data', c => { data += c; if (data.length > 4096) { big = true; req.destroy(); } });
    req.on('end', async () => {
      if (big) return;
      let body; try { body = JSON.parse(data || '{}'); } catch (e) { return send(400, { error: 'bad_json' }); }
      try {
        const [c, o] = path === '/auth/request' ? await authRequest(body, ipOf(req)) : authVerify(body, ipOf(req));
        send(c, o);
      } catch (e) { console.error(e); send(500, { error: 'server' }); }
    });
    return;
  }
  send(404, { error: 'not_found' });
});

/* ---------- WebSocket rooms ---------- */
const wss = new WebSocketServer({ server, maxPayload: 4096 }); // no origin check: page is opened from file:// (Origin may be "null")
let nextId = 1;
const jsend = (c, o) => { try { if (c.ws.readyState === 1) c.ws.send(JSON.stringify(o)); } catch (e) {} };
const peerList = r => [...r.values()].map(c => ({ id: c.id, presence: c.presence === undefined ? null : c.presence }));
function leaveRoom(c) {
  if (!c.room) return;
  const r = rooms.get(c.room); const name = c.room; c.room = null; c.presence = undefined;
  if (!r) return;
  r.delete(c.id);
  if (r.size === 0) rooms.delete(name);
  else { const pl = peerList(r); r.forEach(p => jsend(p, { type: 'peers', peers: pl })); }
}
function doJoin(c, name, mode) {
  if (typeof name !== 'string' || !/^g\d{4}$/.test(name)) return jsend(c, { type: 'err', code: 'no_room' });
  if (c.room) leaveRoom(c);
  let r = rooms.get(name);
  if (r) { // same account already inside (old/dead socket or 2nd phone): replace it
    for (const p of [...r.values()]) if (p.email === c.email) { jsend(p, { type: 'err', code: 'replaced' }); leaveRoom(p); }
    r = rooms.get(name);
  }
  if (mode === 'create' && r) return jsend(c, { type: 'err', code: 'exists' });
  if (mode === 'join' && !r) return jsend(c, { type: 'err', code: 'no_room' });
  if (!r) { if (rooms.size >= +(process.env.MAX_ROOMS || 3000)) return jsend(c, { type: 'err', code: 'busy' }); r = new Map(); rooms.set(name, r); }
  if (r.size >= 2) return jsend(c, { type: 'err', code: 'room_full' });
  r.set(c.id, c); c.room = name; c.presence = undefined;
  const pl = peerList(r);
  jsend(c, { type: 'joined', you: c.id, peers: pl });
  r.forEach(p => { if (p !== c) jsend(p, { type: 'peers', peers: pl }); });
}
wss.on('connection', (ws, req) => {
  const c = { ws, id: 'p' + (nextId++), email: null, room: null, presence: undefined, ip: ipOf(req), n: 0, t0: Date.now() };
  const authTimer = setTimeout(() => { if (!c.email) ws.terminate(); }, 8000);
  ws.on('pong', () => { ws._dead = false; });
  ws.on('error', () => {});
  ws.on('close', () => { clearTimeout(authTimer); leaveRoom(c); });
  ws.on('message', raw => {
    const now = Date.now(); if (now - c.t0 > 1000) { c.t0 = now; c.n = 0; }
    if (++c.n > 60) return; // flood guard
    let m; try { m = JSON.parse(raw.toString()); } catch (e) { return; }
    if (!m || typeof m.type !== 'string') return;
    if (!c.email) {
      if (m.type !== 'auth') return;
      const e = checkToken(m.token);
      if (!e) { jsend(c, { type: 'err', code: 'auth' }); return setTimeout(() => ws.close(), 100); }
      c.email = e; return jsend(c, { type: 'authed', email: e });
    }
    switch (m.type) {
      case 'ping': return jsend(c, { type: 'pong' });
      case 'join': return doJoin(c, m.room, m.mode);
      case 'leave': return leaveRoom(c);
      case 'emit': {
        if (!c.room || typeof m.topic !== 'string' || m.topic.length > 32) return;
        const r = rooms.get(c.room); if (!r) return;
        r.forEach(p => jsend(p, { type: 'msg', topic: m.topic, data: m.data, from: c.id }));
        return;
      }
      case 'presence': {
        if (!c.room || typeof m.data !== 'object' || m.data === null) return;
        c.presence = m.data;
        const r = rooms.get(c.room); if (!r) return;
        r.forEach(p => { if (p !== c) jsend(p, { type: 'presence', from: c.id, data: m.data }); });
      }
    }
  });
});
const hb = setInterval(() => {
  wss.clients.forEach(ws => { // no pong since last round => dead
    if (ws._dead) return ws.terminate();
    ws._dead = true; try { ws.ping(); } catch (e) {}
  });
}, 30000);
wss.on('close', () => clearInterval(hb));
setInterval(() => { const n = Date.now(); for (const [k, v] of otps) if (n > v.exp) otps.delete(k); for (const [k, v] of buckets) if (!v.length || n - v[v.length - 1] > HOUR) buckets.delete(k); }, 5 * 60 * 1000).unref();

server.listen(PORT, () => console.log('server on :' + PORT + ' email=' + (PROVIDER || (DEV_LOG_CODES ? 'DEV-LOG' : 'NONE'))));
module.exports = { server };
