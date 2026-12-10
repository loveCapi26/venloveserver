// Capi own server on any machine with Node 24+ (for example a free Oracle Cloud VM), plus TURN.
// Run:  npm install  &&  node node/server.ts
// Put it behind a TLS proxy (Caddy) — browsers only connect to wss:// from an https page.
//
// Environment:
//   PORT          port to listen on (default 8080)
//   DATA          file for keys, settings and waiting data (default ./capi-data.json)
//   TURN_SECRET   coturn «static-auth-secret»; with TURN_URLS the server hands out TURN logins
//   TURN_URLS     comma-separated, e.g. turn:203.0.113.5:3478,turns:turn.example.org:5349
//   CF_TURN_KEY_ID, CF_TURN_KEY_SECRET   or Cloudflare Realtime TURN of the owner instead of coturn
//   TLS_CERT, TLS_KEY   PEM files: the server speaks https / wss itself (a laptop in a room with no
//                 internet, docs/local.md); then / shows a short page for accepting the certificate
//   APP           folder with a built app (dist): served at / so phones without it can open it here
//   APP_URL       the app's address: until claimed, / shows a button back there that claims the server
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import nodePath from 'node:path';
import { WebSocketServer, type WebSocket } from 'ws';
import { cloudflareTurn, DAV_CORS, DAV_MAX_BYTES, DAV_METHODS, davAllowed, davHeaders, davTarget, forwardPush, Hub, keyFromProtocols, orderTurnUrls, setupPage, turnCredentials, type Sock, type SockMeta, type Store } from '../src/hub.ts';

const PORT = Number(process.env.PORT ?? 8080);
const DATA = process.env.DATA ?? './capi-data.json';
const TURN_SECRET = process.env.TURN_SECRET ?? '';
const TURN_URLS = (process.env.TURN_URLS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
const CF_ID = process.env.CF_TURN_KEY_ID ?? '';
const CF_SECRET = process.env.CF_TURN_KEY_SECRET ?? '';
const HAS_TURN = !!(CF_ID && CF_SECRET) || !!(TURN_SECRET && TURN_URLS.length);
const TLS = process.env.TLS_CERT && process.env.TLS_KEY ? { cert: fs.readFileSync(process.env.TLS_CERT), key: fs.readFileSync(process.env.TLS_KEY) } : null;
const APP = process.env.APP ? nodePath.resolve(process.env.APP, 'index.html') : '';
/** As on Cloudflare: a fresh server's address shows a button back to the app until it is claimed. */
const APP_URL = process.env.APP_URL ?? '';

// ---- a small file store -------------------------------------------------------------------------
let data: Record<string, unknown> = {};
try {
  data = JSON.parse(fs.readFileSync(DATA, 'utf8'));
} catch {
  data = {};
}
let saving: ReturnType<typeof setTimeout> | null = null;
const save = () => {
  saving ??= setTimeout(() => {
    saving = null;
    fs.writeFileSync(DATA + '.tmp', JSON.stringify(data));
    fs.renameSync(DATA + '.tmp', DATA);
  }, 300);
};
const store: Store = {
  get: async <T>(k: string) => data[k] as T | undefined,
  put: async (k, v) => {
    data[k] = v;
    save();
  },
  delete: async (k) => {
    delete data[k];
    save();
  },
  list: async <T>(prefix: string) => new Map(Object.entries(data).filter(([k]) => k.startsWith(prefix)) as [string, T][]),
};

// ---- sockets ----------------------------------------------------------------------------------------
const sockets = new Set<{ ws: WebSocket; meta: SockMeta }>();
const sockOf = (e: { ws: WebSocket; meta: SockMeta }): Sock => ({
  get meta() {
    return e.meta;
  },
  set meta(m: SockMeta) {
    e.meta = m;
  },
  send: (text) => {
    if (e.ws.readyState === e.ws.OPEN) e.ws.send(text);
  },
  sendBytes: (bytes) => {
    if (e.ws.readyState === e.ws.OPEN) e.ws.send(bytes);
  },
  save: (m) => {
    e.meta = m;
  },
});
const hub = new Hub(store, () => [...sockets].map(sockOf), undefined, { turn: HAS_TURN });
setInterval(() => void hub.cleanup(), 3_600_000);

const notFound = (res: http.ServerResponse) => {
  res.writeHead(404);
  res.end();
};
const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'authorization, content-type', 'access-control-allow-methods': 'GET, POST' };
const bearer = (req: http.IncomingMessage) => String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '');

/** Only on a local server: the app itself, or a page that says the certificate was accepted. */
const LOCAL_PAGE = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>OK</title>
<body style="font:18px system-ui;margin:2em;max-width:30em"><h1>Сервер працює</h1>
<p>Сертифікат прийнято. Повернись у застосунок і підключи цю адресу: <b id="a"></b></p>
<script>document.getElementById('a').textContent = location.origin</script>`;

const handler = async (req: http.IncomingMessage, res: http.ServerResponse) => {
  const path = new URL(req.url ?? '/', 'http://x').pathname;
  if (path === '/' && req.method === 'GET' && APP_URL && !APP && (await hub.setupOpen())) {
    const host = String(req.headers.host ?? `localhost:${PORT}`);
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    return res.end(setupPage(APP_URL, `${TLS ? 'https' : 'http'}://${host}`));
  }
  if (path === '/' && req.method === 'GET' && (APP || TLS)) {
    if (APP && fs.existsSync(APP)) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(APP));
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    return res.end(LOCAL_PAGE);
  }
  if (path === '/dav') {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, DAV_CORS);
      return res.end();
    }
    const who = await hub.auth(bearer(req));
    const header = (h: string) => (typeof req.headers[h] === 'string' ? (req.headers[h] as string) : null);
    const target = davTarget(header('x-dav-url'));
    if (!davAllowed(who) || !target || !DAV_METHODS.includes(req.method ?? '')) return notFound(res);
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > DAV_MAX_BYTES) {
        res.writeHead(413, DAV_CORS);
        return res.end();
      }
      chunks.push(c as Buffer);
    }
    const r = await fetch(target, { method: req.method, headers: davHeaders(header), body: req.method === 'GET' || req.method === 'HEAD' ? undefined : Buffer.concat(chunks), redirect: 'manual' }).catch(() => null);
    if (!r) {
      res.writeHead(502, DAV_CORS);
      return res.end();
    }
    const out: Record<string, string> = { ...DAV_CORS };
    for (const h of ['etag', 'content-type', 'last-modified']) {
      const v = r.headers.get(h);
      if (v) out[h] = v;
    }
    res.writeHead(r.status, out);
    return res.end(Buffer.from(await r.arrayBuffer()));
  }
  if (path !== '/push' && path !== '/turn') return notFound(res);
  if (req.method === 'OPTIONS') {
    res.writeHead(204, cors);
    return res.end();
  }
  const who = await hub.auth(bearer(req));
  if (!who || who.role === 'unclaimed') return notFound(res);
  if (path === '/turn' && req.method === 'GET') {
    if (!HAS_TURN) return notFound(res);
    if (!(await hub.turnAllowed(who))) {
      res.writeHead(429, { ...cors, 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'limit' }));
    }
    const iceServers =
      CF_ID && CF_SECRET
        ? await cloudflareTurn(CF_ID, CF_SECRET, (await hub.config()).turnTtl)
        : [await turnCredentials(TURN_SECRET, orderTurnUrls(TURN_URLS))];
    res.writeHead(iceServers ? 200 : 502, { ...cors, 'content-type': 'application/json' });
    return res.end(JSON.stringify(iceServers ? { iceServers } : { error: 'turn' }));
  }
  if (path === '/push' && req.method === 'POST') {
    let body = '';
    for await (const chunk of req) body += chunk;
    const status = await forwardPush(body);
    if (status === null) return notFound(res);
    res.writeHead(200, { ...cors, 'content-type': 'application/json' });
    return res.end(JSON.stringify({ status }));
  }
  notFound(res);
};
const server = TLS ? https.createServer(TLS, handler) : http.createServer(handler);

const wss = new WebSocketServer({ noServer: true, handleProtocols: (protocols) => (protocols.has('capi') ? 'capi' : false) });

server.on('upgrade', async (req, socket, head) => {
  const path = new URL(req.url ?? '/', 'http://x').pathname;
  const nostr = path.startsWith('/nostr/');
  const key = nostr ? decodeURIComponent(path.slice(7)) : path === '/ws' ? keyFromProtocols(req.headers['sec-websocket-protocol']) : null;
  const who = await hub.auth(key);
  if (!who) {
    socket.write('HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    return socket.destroy();
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    const entry = { ws, meta: hub.newMeta(nostr ? 'nostr' : 'hub', who) };
    sockets.add(entry);
    ws.on('message', (d, binary) => {
      if (binary) return hub.onBinary(sockOf(entry), d instanceof Buffer ? new Uint8Array(d) : Array.isArray(d) ? new Uint8Array(Buffer.concat(d)) : new Uint8Array(d));
      void hub.onMessage(sockOf(entry), d.toString()).catch(() => {});
    });
    ws.on('close', () => sockets.delete(entry));
    ws.on('error', () => sockets.delete(entry));
  });
});

server.listen(PORT, () => {
  console.log(`Capi server on :${PORT}${HAS_TURN ? ' (TURN logins on)' : ''}${TLS ? ' (https)' : ''}`);
  if (!TLS) return;
  // A laptop in a room: the addresses phones in the same network use.
  for (const list of Object.values(os.networkInterfaces()))
    for (const a of list ?? []) if (a.family === 'IPv4' && !a.internal) console.log(`  https://${a.address}:${PORT}`);
});
