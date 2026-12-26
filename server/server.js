// Flux signaling + relay server. Pure Node.js, no dependencies.
//
//   node server.js [port]            (default UDP 47800; env FLUX_RELAY_MAX_MBPS caps relay bandwidth per session)
//
// Hosts register their 9-digit ID; clients ask for a host by ID. Each side learns the other's public
// (NAT-mapped) and LAN addresses and punches a direct UDP path. If punching fails the server relays the
// packets as-is: they are end-to-end encrypted, the server never has the keys.
'use strict';
const dgram = require('dgram');
const crypto = require('crypto');

const PORT = parseInt(process.argv[2] || process.env.FLUX_PORT || '47800', 10);
const PKT_SIGNAL = 0x01, PKT_RELAY = 0x03;
const HOST_TTL_MS = 45000;      // hosts re-register every 15 s
const SESSION_TTL_MS = 120000;  // sessions idle this long are dropped
const MAX_HOSTS = 5000, MAX_SESSIONS = 2000, MAX_SESSIONS_PER_IP = 20;
const RELAY_MAX_BPS = parseInt(process.env.FLUX_RELAY_MAX_MBPS || '100', 10) * 1e6 / 8;

const sock = dgram.createSocket('udp4');
const hosts = new Map();     // id -> { addr, port, local, seen }
const sessions = new Map();  // session -> { hostId, host, client, relay, seen, bytes, windowStart }

const ep = (r) => `${r.address}:${r.port}`;
const log = (...a) => console.log(new Date().toISOString().slice(11, 23), ...a);
const same = (a, r) => a.addr === r.address && a.port === r.port;

function parseKV(text) {
  const kv = Object.create(null);
  for (const tok of text.split(' ')) {
    const i = tok.indexOf('=');
    if (i > 0) kv[tok.slice(0, i)] = tok.slice(i + 1);
  }
  return kv;
}

function signal(addr, port, fields) {
  const text = Object.entries(fields).map(([k, v]) => `${k}=${v}`).join(' ');
  sock.send(Buffer.concat([Buffer.from([PKT_SIGNAL]), Buffer.from(text)]), port, addr);
}

function onSignal(kv, r) {
  switch (kv.op) {
    case 'register': {
      if (!/^\d{6,12}$/.test(kv.id || '')) return signal(r.address, r.port, { op: 'error', msg: 'bad_id' });
      const prev = hosts.get(kv.id);
      // Somebody else must not take over an ID that is in use (hosts register every 15 s; a new address is fine once
      // the old one went quiet, a new port of the same address at once).
      if (prev && prev.addr !== r.address && Date.now() - prev.seen < 20000) return signal(r.address, r.port, { op: 'error', msg: 'id_in_use' });
      if (!prev && hosts.size >= MAX_HOSTS) return;
      if (!prev || !same(prev, r)) log(`host ${kv.id} registered from ${ep(r)}`);
      hosts.set(kv.id, { addr: r.address, port: r.port, local: (kv.local || '').slice(0, 300), seen: Date.now() });
      signal(r.address, r.port, { op: 'registered', public: ep(r) });
      break;
    }
    case 'connect': {
      const host = hosts.get(kv.id || '');
      if (!host) return signal(r.address, r.port, { op: 'error', msg: 'not_found' });
      // Clients retry "connect" every second until answered: reuse their session.
      let sid = null;
      for (const [id, s] of sessions) if (same(s.client, r) && s.hostId === kv.id) sid = id;
      if (sid === null) {
        let mine = 0;
        for (const s of sessions.values()) if (s.client.addr === r.address) mine++;
        if (sessions.size >= MAX_SESSIONS || mine >= MAX_SESSIONS_PER_IP) return;
        do { sid = crypto.randomBytes(4).readUInt32LE(0); } while (sid === 0 || sessions.has(sid));
        sessions.set(sid, {
          hostId: kv.id, host: { addr: host.addr, port: host.port }, client: { addr: r.address, port: r.port },
          relay: false, seen: Date.now(), bytes: 0, windowStart: Date.now(),
        });
        log(`session ${sid}: ${ep(r)} -> host ${kv.id}`);
      }
      signal(host.addr, host.port, { op: 'incoming', session: sid, public: ep(r), local: (kv.local || '').slice(0, 300) });
      signal(r.address, r.port, { op: 'peer', session: sid, public: `${host.addr}:${host.port}`, local: host.local });
      break;
    }
    case 'relay': {
      const sid = parseInt(kv.session || '0', 10);
      const s = sessions.get(sid);
      if (!s || !same(s.client, r)) return;
      if (!s.relay) log(`session ${sid}: relaying (no direct path)`);
      s.relay = true;
      s.seen = Date.now();
      signal(r.address, r.port, { op: 'relay_ok', session: sid });
      break;
    }
  }
}

function onRelay(msg, r) {
  if (msg.length < 6) return;
  const s = sessions.get(msg.readUInt32LE(1));
  if (!s || !s.relay) return;
  const fromHost = same(s.host, r);
  if (!fromHost && !same(s.client, r)) {
    // The client roamed (Wi-Fi -> 4G): its encrypted packets prove nothing to us, so only accept a new
    // client address while the host is still talking to this session.
    return;
  }
  const now = Date.now();
  if (now - s.windowStart >= 1000) { s.windowStart = now; s.bytes = 0; }
  s.bytes += msg.length;
  if (s.bytes > RELAY_MAX_BPS) return;
  s.seen = now;
  const to = fromHost ? s.client : s.host;
  sock.send(msg, to.port, to.addr);
}

sock.on('message', (msg, r) => {
  if (!msg.length) return;
  if (msg[0] === PKT_SIGNAL) onSignal(parseKV(msg.subarray(1).toString()), r);
  else if (msg[0] === PKT_RELAY) onRelay(msg, r);
});

setInterval(() => {
  const now = Date.now();
  for (const [id, h] of hosts) if (now - h.seen > HOST_TTL_MS) { hosts.delete(id); log(`host ${id} went away`); }
  for (const [id, s] of sessions) if (now - s.seen > SESSION_TTL_MS) sessions.delete(id);
}, 5000);

sock.on('error', (e) => { console.error(e); process.exit(1); });
sock.bind(PORT, () => {
  sock.setRecvBufferSize(8 << 20);
  sock.setSendBufferSize(8 << 20);
  log(`Flux signaling/relay server listening on UDP ${PORT}`);
});
