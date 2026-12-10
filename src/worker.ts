// Capi own server on Cloudflare Workers + one Durable Object (SQLite storage, free plan).
// Sockets use the hibernation API, so an idle connection costs nothing.
// Optional secrets for TURN (Cloudflare Realtime TURN key of the owner):
//   npx wrangler secret put CF_TURN_KEY_ID      — the key ID
//   npx wrangler secret put CF_TURN_KEY_SECRET  — the key secret (API token)
import { DurableObject } from 'cloudflare:workers';
import { cloudflareTurn, DAV_CORS, DAV_MAX_BYTES, DAV_METHODS, davAllowed, davHeaders, davTarget, forwardPush, Hub, keyFromProtocols, setupPage, type Sock, type SockMeta, type Store } from './hub';

interface Env {
  HUB: DurableObjectNamespace<CapiHub>;
  CF_TURN_KEY_ID?: string;
  CF_TURN_KEY_SECRET?: string;
  /** Where the app lives: the setup page sends the person back there (wrangler.toml [vars]). */
  APP_URL?: string;
}

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': 'authorization, content-type' };

/** The same bare answer as an address with nothing on it. */
const notFound = () => new Response(null, { status: 404 });

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (path !== '/' && path !== '/dav' && path !== '/ws' && path !== '/push' && path !== '/turn' && !path.startsWith('/nostr/')) return notFound();
    return env.HUB.get(env.HUB.idFromName('hub')).fetch(request);
  },
};

export class CapiHub extends DurableObject<Env> {
  private hub: Hub;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const storage = ctx.storage;
    const store: Store = {
      get: (k) => storage.get(k),
      put: (k, v) => storage.put(k, v),
      delete: async (k) => void (await storage.delete(k)),
      list: (prefix) => storage.list({ prefix }),
    };
    this.hub = new Hub(store, () => ctx.getWebSockets().map((ws) => this.sock(ws)), undefined, { turn: !!(env.CF_TURN_KEY_ID && env.CF_TURN_KEY_SECRET) });
  }

  private sock(ws: WebSocket): Sock {
    const s: Sock = {
      meta: ws.deserializeAttachment() as SockMeta,
      send: (text) => {
        try {
          ws.send(text);
        } catch {
          /* closed */
        }
      },
      sendBytes: (bytes) => {
        try {
          ws.send(bytes);
        } catch {
          /* closed */
        }
      },
      save: (meta) => ws.serializeAttachment(meta),
    };
    return s;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    // Daily clean-up of what nobody picked up.
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(Date.now() + 86_400_000);

    // Right after «Deploy»: one page back to the app, until the server is claimed (or a day passes).
    if (url.pathname === '/') {
      if (request.method !== 'GET' || !this.env.APP_URL || !(await this.hub.setupOpen())) return notFound();
      return new Response(setupPage(this.env.APP_URL, url.origin), { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' } });
    }

    // WebDAV through the server, for a cloud that does not let the browser in.
    if (url.pathname === '/dav') {
      if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: DAV_CORS });
      const who = await this.hub.auth((request.headers.get('authorization') ?? '').replace(/^Bearer\s+/i, ''));
      const target = davTarget(request.headers.get('x-dav-url'));
      if (!davAllowed(who) || !target || !DAV_METHODS.includes(request.method)) return notFound();
      if (Number(request.headers.get('content-length') ?? 0) > DAV_MAX_BYTES) return new Response(null, { status: 413, headers: DAV_CORS });
      const body = request.method === 'GET' || request.method === 'HEAD' ? undefined : await request.arrayBuffer();
      const res = await fetch(target, { method: request.method, headers: davHeaders((h) => request.headers.get(h)), body, redirect: 'manual' });
      const headers = new Headers(DAV_CORS);
      for (const h of ['etag', 'content-type', 'content-length', 'last-modified']) {
        const v = res.headers.get(h);
        if (v) headers.set(h, v);
      }
      return new Response(res.body, { status: res.status, headers });
    }

    if (url.pathname === '/turn') {
      if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
      const who = await this.hub.auth((request.headers.get('authorization') ?? '').replace(/^Bearer\s+/i, ''));
      const id = this.env.CF_TURN_KEY_ID;
      const secret = this.env.CF_TURN_KEY_SECRET;
      if (!who || who.role === 'unclaimed' || request.method !== 'GET' || !id || !secret) return notFound();
      if (!(await this.hub.turnAllowed(who))) return new Response(JSON.stringify({ error: 'limit' }), { status: 429, headers: { ...CORS, 'content-type': 'application/json' } });
      const iceServers = await cloudflareTurn(id, secret, (await this.hub.config()).turnTtl);
      if (!iceServers) return new Response(JSON.stringify({ error: 'turn' }), { status: 502, headers: { ...CORS, 'content-type': 'application/json' } });
      return new Response(JSON.stringify({ iceServers }), { headers: { ...CORS, 'content-type': 'application/json' } });
    }

    if (url.pathname === '/push') {
      if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
      const key = (request.headers.get('authorization') ?? '').replace(/^Bearer\s+/i, '');
      const who = await this.hub.auth(key);
      if (!who || who.role === 'unclaimed' || request.method !== 'POST') return notFound();
      const status = await forwardPush(await request.text());
      if (status === null) return notFound();
      return new Response(JSON.stringify({ status }), { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
    }

    if (request.headers.get('upgrade') !== 'websocket') return notFound();
    const nostr = url.pathname.startsWith('/nostr/');
    const key = nostr ? decodeURIComponent(url.pathname.slice(7)) : keyFromProtocols(request.headers.get('sec-websocket-protocol'));
    const who = await this.hub.auth(key);
    if (!who) return notFound();
    const pair = new WebSocketPair();
    const [client, server] = [pair[0], pair[1]];
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment(this.hub.newMeta(nostr ? 'nostr' : 'hub', who));
    return new Response(null, { status: 101, webSocket: client, headers: nostr ? {} : { 'sec-websocket-protocol': 'capi' } });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== 'string') return this.hub.onBinary(this.sock(ws), new Uint8Array(message));
    await this.hub.onMessage(this.sock(ws), message);
  }

  async webSocketClose(ws: WebSocket, code: number): Promise<void> {
    try {
      ws.close(code, 'bye');
    } catch {
      /* already closed */
    }
  }

  async alarm(): Promise<void> {
    await this.hub.cleanup();
    await this.ctx.storage.setAlarm(Date.now() + 86_400_000);
  }
}
