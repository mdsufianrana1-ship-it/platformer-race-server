// Platformer race server — no login. Players are identified by a random id the game makes on the phone.
const http = require('http');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const MAX_PLAYERS = 2;

const rooms = new Map();   // roomName -> Map(id -> client)
let players = 0;

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400'
};

const server = http.createServer((req, res) => {
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
  const url = (req.url || '').split('?')[0];
  if (url === '/' || url === '/health') {
    res.writeHead(200, Object.assign({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, CORS));
    return res.end(JSON.stringify({ ok: true, rooms: rooms.size, players, t: Date.now() }));
  }
  res.writeHead(404, Object.assign({ 'Content-Type': 'application/json' }, CORS));
  res.end(JSON.stringify({ error: 'not_found' }));
});

const wss = new WebSocketServer({ server, maxPayload: 16 * 1024 });

const send = (ws, obj) => { try { if (ws.readyState === 1) ws.send(JSON.stringify(obj)); } catch (e) {} };
const idOf = token => crypto.createHash('sha1').update(token).digest('hex').slice(0, 8);
const peerList = room => [...room.values()].map(c => ({ id: c.id, presence: c.presence }));

function dropRoom(name) { const r = rooms.get(name); if (r && r.size === 0) rooms.delete(name); }

function leave(c) {
  const name = c.room;
  if (!name) return;
  const room = rooms.get(name);
  c.room = null;
  if (!room) return;
  if (room.get(c.id) === c) room.delete(c.id);
  if (room.size === 0) rooms.delete(name);
  else for (const o of room.values()) send(o.ws, { type: 'peers', peers: peerList(room) });
}

wss.on('connection', ws => {
  const c = { ws, id: null, token: null, authed: false, room: null, presence: null, last: Date.now(), tokens: 100, tt: Date.now() };
  ws._c = c;
  players++;

  ws.on('message', raw => {
    c.last = Date.now();
    // simple rate limit: 100 messages / second
    const now = Date.now();
    c.tokens = Math.min(100, c.tokens + (now - c.tt) / 10); c.tt = now;
    if (c.tokens < 1) return;
    c.tokens--;

    let m; try { m = JSON.parse(raw.toString()); } catch (e) { return; }
    if (!m || typeof m !== 'object') return;

    if (m.type === 'ping') return send(ws, { type: 'pong' });

    if (m.type === 'auth') {
      const t = typeof m.token === 'string' ? m.token : '';
      if (!/^[A-Za-z0-9_-]{16,64}$/.test(t)) { send(ws, { type: 'err', code: 'auth' }); return ws.close(); }
      c.token = t; c.id = idOf(t); c.authed = true;
      return send(ws, { type: 'authed' });
    }
    if (!c.authed) { send(ws, { type: 'err', code: 'auth' }); return; }

    if (m.type === 'join') {
      const name = typeof m.room === 'string' ? m.room : '';
      if (!/^[\w-]{1,24}$/.test(name)) return send(ws, { type: 'err', code: 'no_room' });
      const mode = m.mode === 'create' || m.mode === 'join' ? m.mode : 'auto';
      leave(c);
      let room = rooms.get(name);
      if (room) {
        // same player coming back on a new connection: replace the old one
        const old = room.get(c.id);
        if (old && old !== c) { room.delete(c.id); old.room = null; send(old.ws, { type: 'err', code: 'replaced' }); try { old.ws.close(); } catch (e) {} }
      }
      if (mode === 'create' && room && room.size > 0) return send(ws, { type: 'err', code: 'exists' });
      if (mode === 'join' && (!room || room.size === 0)) return send(ws, { type: 'err', code: 'no_room' });
      if (!room) { room = new Map(); rooms.set(name, room); }
      if (room.size >= MAX_PLAYERS) { dropRoom(name); return send(ws, { type: 'err', code: 'room_full' }); }
      c.room = name; c.presence = null;
      room.set(c.id, c);
      send(ws, { type: 'joined', you: c.id, peers: peerList(room) });
      for (const o of room.values()) if (o !== c) send(o.ws, { type: 'peers', peers: peerList(room) });
      return;
    }

    if (m.type === 'leave') return leave(c);

    const room = c.room && rooms.get(c.room);
    if (!room) return;

    if (m.type === 'emit') {
      const topic = typeof m.topic === 'string' ? m.topic.slice(0, 32) : '';
      if (!topic) return;
      const out = { type: 'msg', topic, data: m.data, from: c.id };
      for (const o of room.values()) send(o.ws, out);   // everybody, including the sender
      return;
    }
    if (m.type === 'presence') {
      c.presence = m.data;
      const out = { type: 'presence', from: c.id, data: m.data };
      for (const o of room.values()) if (o !== c) send(o.ws, out);
    }
  });

  ws.on('close', () => { players = Math.max(0, players - 1); leave(c); });
  ws.on('error', () => {});
});

// drop dead connections (phone lost network without closing)
setInterval(() => {
  const now = Date.now();
  for (const ws of wss.clients) if (ws._c && now - ws._c.last > 80000) ws.terminate();
}, 30000);
server.listen(PORT, () => console.log('race server on ' + PORT));
