// Capi own server: the logic shared by the Cloudflare Worker (Durable Object) and the Node version.
//
// What it does (plan, step 6): passes live chat data between its owner and the owner's friends when
// they cannot connect directly; optionally keeps encrypted data for an offline recipient («waiting»
// mode) until it is picked up; is a private Nostr relay for ephemeral events; forwards Web Push.
// Calls (stage «Дзвінки через будь-яку мережу»): hands out TURN logins (Cloudflare Realtime TURN of
// the owner, a few per friend per day) and, when even TURN is blocked, passes a call's media between
// two sockets of one «pipe» room: binary frames sealed by the apps with the chat key.
// Everything it carries is sealed by the apps with chat keys: the server cannot read any of it.
//
// Access: every request carries a key. The owner's key is set by the first «claim»; each friend has
// a key of their own (the server keeps only its SHA-256), revocable one by one. A request without a
// valid key gets the same bare «404» as an empty address.
//
// Written with erasable TypeScript only, so Node runs it as is.

export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  list<T>(prefix: string): Promise<Map<string, T>>;
}

/**
 * owner: who claimed the server. friend: a key the owner (or a member) made for one person.
 * member: a friend of the owner who uses the server as their own («Використати сервер друга»): can
 * make and revoke keys for their own contacts, but not change the settings or see others' keys.
 */
export type Role = 'owner' | 'member' | 'friend' | 'unclaimed';

export interface SockMeta {
  kind: 'hub' | 'nostr';
  /** Tells sockets apart (the Worker wraps the same socket in a new object each time). */
  id?: string;
  /** Call pipes this socket joined (at most PIPE_ROOMS). */
  rooms?: string[];
  /** SHA-256 of the key the socket came with. */
  key: string;
  role: Role;
  boxes: string[];
  subs?: Record<string, NostrFilter[]>;
}

export interface Sock {
  meta: SockMeta;
  send(text: string): void;
  /** A binary frame (call pipes). */
  sendBytes?(bytes: Uint8Array): void;
  /** Keeps the changed meta (hibernating sockets lose memory). */
  save(meta: SockMeta): void;
}

export interface KeyRow {
  hash: string;
  label: string;
  added: number;
  lastSeen: number | null;
  revoked: number | null;
  /** A member key (see Role). */
  member?: boolean;
  /** Hash of the member who made this key; absent = the owner made it. */
  by?: string;
}

/** How many keys one member may make (their contacts). */
export const MEMBER_KEYS_MAX = 300;
/** After the first request the setup page (the way back to the app after a deploy) works this long, until claimed. */
export const SETUP_MS = 24 * 3_600_000;

export interface Config {
  /** nostore: pass on to whoever listens now, nothing kept; wait: keep for an offline recipient. */
  mode: 'nostore' | 'wait';
  keepDays: number;
  /** Largest item kept or passed. */
  maxBytes: number;
  /** Everything kept together. */
  totalBytes: number;
  /** Friends may pass a call's media through this server when nothing else connects. */
  pipe: boolean;
  /** TURN logins one friend may get per day. */
  turnPerDay: number;
  /** How long a TURN login lasts, seconds (Cloudflare allows up to 48 hours). */
  turnTtl: number;
}

export const DEFAULT_CONFIG: Config = { mode: 'nostore', keepDays: 7, maxBytes: 64 * 1024, totalBytes: 50 * 1024 * 1024, pipe: true, turnPerDay: 20, turnTtl: 6 * 3600 };

/** Room of a call pipe: 16 random bytes in hex. */
const ROOM = /^[0-9a-f]{32}$/;
const PIPE_ROOMS = 4;
/** Largest frame passed through a pipe (a key frame of the call video fits). */
export const PIPE_MAX = 256 * 1024;
/** Bytes one key may push through pipes per minute (about 5 Mbit/s). */
export const PIPE_PER_MINUTE = 40_000_000;

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

interface Kept {
  id: string;
  box: string;
  data: string;
  at: number;
  bytes: number;
}

interface NostrFilter {
  kinds?: number[];
  '#t'?: string[];
}

const BOX = /^[0-9a-f]{32,64}$/;
const MAX_BOXES = 2000;

export async function sha256hex(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  return Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('');
}

function randomId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, '0')).join('');
}

export class Hub {
  store: Store;
  sockets: () => Iterable<Sock>;
  now: () => number;
  /** What this deployment can do besides the basics (told to the owner). */
  features: { turn: boolean };
  /** Pipe traffic per key in the current minute (memory only: a restart forgets it). */
  private pipeUse = new Map<string, { minute: number; bytes: number }>();

  constructor(store: Store, sockets: () => Iterable<Sock>, now: () => number = () => Date.now(), features: { turn: boolean } = { turn: false }) {
    this.store = store;
    this.sockets = sockets;
    this.now = now;
    this.features = features;
  }

  async config(): Promise<Config> {
    return { ...DEFAULT_CONFIG, ...((await this.store.get<Partial<Config>>('config')) ?? {}) };
  }

  /** Who this key is; null = not a valid key (answer 404). */
  async auth(key: string | null | undefined): Promise<{ hash: string; role: Role } | null> {
    if (!key || key.length < 16 || key.length > 200) return null;
    const hash = await sha256hex(key);
    const owner = await this.store.get<string>('owner');
    if (!owner) return { hash, role: 'unclaimed' };
    if (owner === hash) return { hash, role: 'owner' };
    const row = await this.store.get<KeyRow>('key:' + hash);
    if (!row || row.revoked) return null;
    if (row.by) {
      // A key made by a member stops working with the member's key.
      const by = await this.store.get<KeyRow>('key:' + row.by);
      if (!by || by.revoked) return null;
    }
    if (!row.lastSeen || this.now() - row.lastSeen > 600_000) await this.store.put('key:' + hash, { ...row, lastSeen: this.now() });
    return { hash, role: row.member ? 'member' : 'friend' };
  }

  /** A socket has just been accepted: nothing to do until it says what it listens to. */
  newMeta(kind: 'hub' | 'nostr', who: { hash: string; role: Role }): SockMeta {
    return { kind, id: randomId(), key: who.hash, role: who.role, boxes: [], ...(kind === 'nostr' ? { subs: {} } : {}) };
  }

  /** The key may have been revoked since the socket opened. */
  private async stillValid(sock: Sock): Promise<boolean> {
    if (sock.meta.role !== 'friend' && sock.meta.role !== 'member') return true;
    const row = await this.store.get<KeyRow>('key:' + sock.meta.key);
    if (!row || row.revoked) return false;
    if (!row.by) return true;
    const by = await this.store.get<KeyRow>('key:' + row.by);
    return !!by && !by.revoked;
  }

  /**
   * The page a fresh server shows at its address: the way back to the app after «Deploy». Only while
   * nobody claimed it, and only for a day after its first request (then the address shows nothing).
   */
  async setupOpen(): Promise<boolean> {
    if (await this.store.get('owner')) return false;
    let born = await this.store.get<number>('born');
    if (!born) {
      born = this.now();
      await this.store.put('born', born);
    }
    return this.now() - born < SETUP_MS;
  }

  async onMessage(sock: Sock, text: string): Promise<void> {
    if (sock.meta.kind === 'nostr') return this.onNostr(sock, text);
    let m: Record<string, unknown>;
    try {
      m = JSON.parse(text);
    } catch {
      return;
    }
    const reply = (o: unknown) => sock.send(JSON.stringify(o));
    const ref = m.ref;
    if (!(await this.stillValid(sock))) return reply({ op: 'error', ref, error: 'revoked' });

    if (sock.meta.role === 'unclaimed') {
      if (m.op !== 'claim') return reply({ op: 'error', ref, error: 'unclaimed' });
      if (await this.store.get('owner')) return reply({ op: 'error', ref, error: 'taken' });
      await this.store.put('owner', sock.meta.key);
      sock.meta = { ...sock.meta, role: 'owner' };
      sock.save(sock.meta);
      return reply({ op: 'claimed', ref });
    }

    switch (m.op) {
      case 'hello':
        return reply({ op: 'hello', ref, role: sock.meta.role, config: sock.meta.role === 'owner' ? await this.config() : undefined, turn: this.features.turn });
      case 'pipe': {
        const room = typeof m.room === 'string' && ROOM.test(m.room) ? m.room : null;
        if (!room) return reply({ op: 'error', ref, error: 'bad room' });
        if (sock.meta.role !== 'owner' && !(await this.config()).pipe) return reply({ op: 'error', ref, error: 'pipe off' });
        const rooms = [...(sock.meta.rooms ?? []).filter((r) => r !== room), room].slice(-PIPE_ROOMS);
        sock.meta = { ...sock.meta, rooms };
        sock.save(sock.meta);
        let n = 0;
        for (const s of this.sockets()) {
          if (s.meta.id === sock.meta.id || !s.meta.rooms?.includes(room)) continue;
          n++;
          s.send(JSON.stringify({ op: 'pipe-peer', room }));
        }
        return reply({ op: 'piped', ref, room, n });
      }
      case 'unpipe': {
        const room = typeof m.room === 'string' ? m.room : '';
        if (!sock.meta.rooms?.includes(room)) return;
        const rooms = sock.meta.rooms.filter((r) => r !== room);
        sock.meta = { ...sock.meta, rooms };
        sock.save(sock.meta);
        // The other end learns the call is over even if the last frame was lost.
        for (const s of this.sockets()) if (s.meta.id !== sock.meta.id && s.meta.rooms?.includes(room)) s.send(JSON.stringify({ op: 'pipe-left', room }));
        return;
      }
      case 'listen': {
        const boxes = Array.isArray(m.boxes) ? m.boxes.filter((b): b is string => typeof b === 'string' && BOX.test(b)).slice(0, MAX_BOXES) : [];
        sock.meta = { ...sock.meta, boxes };
        sock.save(sock.meta);
        // Whatever waited for these boxes.
        await this.cleanup();
        for (const box of boxes) {
          for (const kept of (await this.store.list<Kept>(`msg:${box}:`)).values()) reply({ op: 'msg', id: kept.id, box: kept.box, data: kept.data });
        }
        return reply({ op: 'listening', ref, n: boxes.length });
      }
      case 'send':
        return reply({ op: 'sent', ref, status: await this.send(m.box, m.data, m.store === true) });
      case 'got': {
        const ids = Array.isArray(m.ids) ? m.ids.filter((x): x is string => typeof x === 'string').slice(0, 500) : [];
        for (const box of sock.meta.boxes) {
          for (const id of ids) {
            const k = `msg:${box}:${id}`;
            const kept = await this.store.get<Kept>(k);
            if (kept) {
              await this.store.delete(k);
              await this.addBytes(-kept.bytes);
            }
          }
        }
        return;
      }
    }

    const member = sock.meta.role === 'member';
    if (sock.meta.role !== 'owner' && !(member && (m.op === 'keys' || m.op === 'addKey' || m.op === 'revoke'))) return reply({ op: 'error', ref, error: 'owner only' });
    switch (m.op) {
      case 'keys': {
        // A member sees only the keys they made.
        const rows = [...(await this.store.list<KeyRow>('key:')).values()].filter((r) => !member || r.by === sock.meta.key);
        return reply({ op: 'keys', ref, keys: rows, bytes: member ? undefined : ((await this.store.get<number>('bytes')) ?? 0) });
      }
      case 'addKey': {
        if (typeof m.hash !== 'string' || !/^[0-9a-f]{64}$/.test(m.hash)) return reply({ op: 'error', ref, error: 'bad hash' });
        const label = typeof m.label === 'string' ? m.label.slice(0, 80) : '';
        const had = await this.store.get<KeyRow>('key:' + m.hash);
        if (member) {
          if (had && had.by !== sock.meta.key) return reply({ op: 'error', ref, error: 'taken' });
          const mine = [...(await this.store.list<KeyRow>('key:')).values()].filter((r) => r.by === sock.meta.key && !r.revoked).length;
          if (!had && mine >= MEMBER_KEYS_MAX) return reply({ op: 'error', ref, error: 'limit' });
        }
        const row: KeyRow = { hash: m.hash, label, added: this.now(), lastSeen: null, revoked: null };
        if (member) row.by = sock.meta.key;
        else if (m.member === true) row.member = true;
        await this.store.put('key:' + m.hash, row);
        return reply({ op: 'ok', ref });
      }
      case 'revoke': {
        const row = typeof m.hash === 'string' ? await this.store.get<KeyRow>('key:' + m.hash) : undefined;
        if (row && member && row.by !== sock.meta.key) return reply({ op: 'error', ref, error: 'not yours' });
        if (row) await this.store.put('key:' + row.hash, { ...row, revoked: this.now() });
        return reply({ op: 'ok', ref });
      }
      case 'config': {
        const cur = await this.config();
        const c = (m.config ?? {}) as Partial<Config>;
        const next: Config = {
          pipe: typeof c.pipe === 'boolean' ? c.pipe : cur.pipe,
          turnPerDay: typeof c.turnPerDay === 'number' ? Math.min(Math.max(0, Math.round(c.turnPerDay)), 1000) : cur.turnPerDay,
          turnTtl: typeof c.turnTtl === 'number' ? Math.min(Math.max(600, Math.round(c.turnTtl)), 48 * 3600) : cur.turnTtl,
          mode: c.mode === 'wait' ? 'wait' : c.mode === 'nostore' ? 'nostore' : cur.mode,
          keepDays: typeof c.keepDays === 'number' ? Math.min(Math.max(1, c.keepDays), 30) : cur.keepDays,
          maxBytes: typeof c.maxBytes === 'number' ? Math.min(Math.max(1024, c.maxBytes), 1024 * 1024) : cur.maxBytes,
          totalBytes: typeof c.totalBytes === 'number' ? Math.min(Math.max(1024 * 1024, c.totalBytes), 1024 * 1024 * 1024) : cur.totalBytes,
        };
        await this.store.put('config', next);
        if (next.mode === 'nostore') await this.wipe();
        return reply({ op: 'config', ref, config: next });
      }
      case 'wipe':
        await this.wipe();
        return reply({ op: 'ok', ref });
    }
    return reply({ op: 'error', ref, error: 'unknown op' });
  }

  /**
   * A binary frame of a call pipe: 16 bytes of the room, then a box sealed by the apps. Passed to the
   * other sockets of the room as it is; nothing is kept, nothing answered.
   */
  onBinary(sock: Sock, bytes: Uint8Array): void {
    if (sock.meta.kind !== 'hub' || sock.meta.role === 'unclaimed' || bytes.length < 17 || bytes.length > PIPE_MAX + 16) return;
    const room = hex(bytes.subarray(0, 16));
    if (!sock.meta.rooms?.includes(room)) return;
    const minute = Math.floor(this.now() / 60_000);
    const use = this.pipeUse.get(sock.meta.key);
    if (!use || use.minute !== minute) this.pipeUse.set(sock.meta.key, { minute, bytes: bytes.length });
    else if ((use.bytes += bytes.length) > PIPE_PER_MINUTE) return;
    for (const s of this.sockets()) if (s.meta.id !== sock.meta.id && s.meta.rooms?.includes(room)) s.sendBytes?.(bytes);
  }

  /** May this key get a TURN login now? The owner always; a friend a few times a day. */
  async turnAllowed(who: { hash: string; role: Role }): Promise<boolean> {
    if (who.role === 'owner') return true;
    if (who.role !== 'friend' && who.role !== 'member') return false;
    const cfg = await this.config();
    const day = Math.floor(this.now() / 86_400_000);
    const k = `turn:${who.hash}:${day}`;
    const used = (await this.store.get<number>(k)) ?? 0;
    if (used >= cfg.turnPerDay) return false;
    await this.store.put(k, used + 1);
    return true;
  }

  /** Live to every socket listening on the box; else kept if the mode and the sender allow it. */
  async send(box: unknown, data: unknown, store: boolean): Promise<'live' | 'stored' | 'offline' | 'refused'> {
    if (typeof box !== 'string' || !BOX.test(box) || typeof data !== 'string') return 'refused';
    const cfg = await this.config();
    if (data.length > cfg.maxBytes) return 'refused';
    const id = randomId();
    let live = false;
    for (const s of this.sockets()) {
      if (s.meta.kind === 'hub' && s.meta.boxes.includes(box)) {
        s.send(JSON.stringify({ op: 'msg', id, box, data, live: true }));
        live = true;
      }
    }
    if (live) return 'live';
    if (!store || cfg.mode !== 'wait') return 'offline';
    const total = (await this.store.get<number>('bytes')) ?? 0;
    if (total + data.length > cfg.totalBytes) return 'refused';
    await this.store.put(`msg:${box}:${id}`, { id, box, data, at: this.now(), bytes: data.length } satisfies Kept);
    await this.addBytes(data.length);
    return 'stored';
  }

  private async addBytes(n: number): Promise<void> {
    const total = Math.max(0, ((await this.store.get<number>('bytes')) ?? 0) + n);
    await this.store.put('bytes', total);
  }

  /** Not picked up in time: deleted. */
  async cleanup(): Promise<void> {
    const cfg = await this.config();
    const today = Math.floor(this.now() / 86_400_000);
    for (const k of (await this.store.list('turn:')).keys()) if (Number(k.slice(k.lastIndexOf(':') + 1)) < today) await this.store.delete(k);
    const limit = this.now() - cfg.keepDays * 86_400_000;
    for (const [k, kept] of await this.store.list<Kept>('msg:')) {
      if (kept.at < limit) {
        await this.store.delete(k);
        await this.addBytes(-kept.bytes);
      }
    }
  }

  async wipe(): Promise<void> {
    for (const k of (await this.store.list('msg:')).keys()) await this.store.delete(k);
    await this.store.put('bytes', 0);
  }

  // ---- private Nostr relay: ephemeral events only, nothing kept ----------------------------------

  async onNostr(sock: Sock, text: string): Promise<void> {
    let m: unknown[];
    try {
      m = JSON.parse(text);
    } catch {
      return;
    }
    if (!Array.isArray(m)) return;
    const send = (o: unknown) => sock.send(JSON.stringify(o));
    if (!(await this.stillValid(sock)) || sock.meta.role === 'unclaimed') return send(['NOTICE', 'restricted']);
    if (m[0] === 'REQ' && typeof m[1] === 'string') {
      const filters = (m.slice(2) as NostrFilter[]).filter((f) => f && typeof f === 'object').slice(0, 10);
      const subs = { ...(sock.meta.subs ?? {}), [m[1]]: filters };
      if (Object.keys(subs).length > 20) return send(['CLOSED', m[1], 'too many subscriptions']);
      sock.meta = { ...sock.meta, subs };
      sock.save(sock.meta);
      return send(['EOSE', m[1]]);
    }
    if (m[0] === 'CLOSE' && typeof m[1] === 'string') {
      const subs = { ...(sock.meta.subs ?? {}) };
      delete subs[m[1]];
      sock.meta = { ...sock.meta, subs };
      sock.save(sock.meta);
      return;
    }
    if (m[0] === 'EVENT' && m[1] && typeof m[1] === 'object') {
      const ev = m[1] as { id?: string; kind?: number; tags?: string[][]; content?: string };
      if (typeof ev.id !== 'string' || typeof ev.kind !== 'number' || ev.kind < 20000 || ev.kind >= 30000 || (ev.content?.length ?? 0) > 64_000) {
        return send(['OK', ev.id ?? '', false, 'blocked: ephemeral events only']);
      }
      const tags = new Set((ev.tags ?? []).filter((t) => t[0] === 't').map((t) => t[1]));
      for (const s of this.sockets()) {
        if (s.meta.kind !== 'nostr') continue;
        for (const [sub, filters] of Object.entries(s.meta.subs ?? {})) {
          const match = filters.some((f) => (!f.kinds || f.kinds.includes(ev.kind!)) && (!f['#t'] || f['#t'].some((t) => tags.has(t))));
          if (match) s.send(JSON.stringify(['EVENT', sub, ev]));
        }
      }
      return send(['OK', ev.id, true, '']);
    }
  }
}

// ---- Web Push forwarding (same rules as server/push-relay) ------------------------------------------

const PUSH_HOSTS = [/^fcm\.googleapis\.com$/, /^updates\.push\.services\.mozilla\.com$/, /(^|\.)push\.apple\.com$/, /(^|\.)notify\.windows\.com$/];
const PUSH_HEADERS = ['ttl', 'urgency', 'topic', 'content-encoding', 'content-type', 'authorization'];

function unb64u(text: string): Uint8Array {
  const s = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

/** Returns the push service's status, or null if the request is not a valid push. */
export async function forwardPush(text: string, send: typeof fetch = fetch): Promise<number | null> {
  let req: { endpoint?: string; headers?: Record<string, unknown>; body?: unknown };
  try {
    req = JSON.parse(text);
  } catch {
    return null;
  }
  let target: URL;
  try {
    target = new URL(String(req.endpoint));
  } catch {
    return null;
  }
  if (target.protocol !== 'https:' || !PUSH_HOSTS.some((h) => h.test(target.hostname))) return null;
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers ?? {})) if (PUSH_HEADERS.includes(k.toLowerCase()) && typeof v === 'string') headers[k] = v;
  if (!headers.TTL && !headers.ttl) headers.TTL = '86400';
  const body = typeof req.body === 'string' && req.body ? unb64u(req.body) : null;
  if (body && body.length > 4096) return 413;
  const res = await send(target.toString(), { method: 'POST', headers, body: body as unknown as BodyInit | null });
  return res.status;
}

export interface IceServer {
  urls: string[];
  username?: string;
  credential?: string;
}

/** TURN over TLS on 443 first: it passes networks that let only web traffic out. */
export function orderTurnUrls(urls: string[]): string[] {
  const rank = (u: string) => (/^turns:.*:443\b/.test(u) ? 0 : /^turn:.*\?transport=udp/.test(u) ? 1 : /^turns:/.test(u) ? 2 : /^turn:/.test(u) ? 3 : 4);
  return [...urls].sort((a, b) => rank(a) - rank(b));
}

/**
 * Short-lived Cloudflare Realtime TURN logins of the server's owner (their TURN key: id and secret
 * as Worker secrets). The API answers with STUN and TURN URLs, including turns:…:443.
 */
export async function cloudflareTurn(keyId: string, secret: string, ttl: number, send: typeof fetch = fetch): Promise<IceServer[] | null> {
  const res = await send(`https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + secret, 'content-type': 'application/json' },
    body: JSON.stringify({ ttl }),
  }).catch(() => null);
  if (!res || !res.ok) return null;
  const body = (await res.json().catch(() => null)) as { iceServers?: unknown } | null;
  const list = Array.isArray(body?.iceServers) ? body.iceServers : body?.iceServers ? [body.iceServers] : [];
  const out: IceServer[] = [];
  for (const raw of list as { urls?: unknown; username?: unknown; credential?: unknown }[]) {
    const urls = (Array.isArray(raw.urls) ? raw.urls : [raw.urls]).filter((u): u is string => typeof u === 'string' && /^turns?:/.test(u));
    if (!urls.length || typeof raw.username !== 'string' || typeof raw.credential !== 'string') continue;
    out.push({ urls: orderTurnUrls(urls), username: raw.username, credential: raw.credential });
  }
  return out.length ? out : null;
}

/** TURN REST credentials (coturn «use-auth-secret»), valid for a day. */
export async function turnCredentials(secret: string, urls: string[], now = Date.now()): Promise<{ urls: string[]; username: string; credential: string }> {
  const username = `${Math.floor(now / 1000) + 86_400}:capi`;
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(username)));
  let s = '';
  for (const b of sig) s += String.fromCharCode(b);
  return { urls, username, credential: btoa(s) };
}

/** Keys arrive as «k.<key>» in Sec-WebSocket-Protocol (browsers cannot set headers on a WebSocket). */
export function keyFromProtocols(header: string | null | undefined): string | null {
  for (const p of (header ?? '').split(',')) {
    const t = p.trim();
    if (t.startsWith('k.')) return t.slice(2);
  }
  return null;
}

/** The link that brings a fresh server's address back into the app (the app then claims it). */
export function setupLink(appUrl: string, origin: string): string {
  return `${appUrl.split('#')[0]}#srv=${encodeURIComponent(origin)}&own=1`;
}

/** A tiny page with one button; no names that would tell what the server is for. */
export function setupPage(appUrl: string, origin: string): string {
  const link = setupLink(appUrl, origin).replace(/&/g, '&amp;').replace(/"/g, '&quot;');
  return `<!doctype html><html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Готово</title>
<body style="font:18px/1.5 system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;background:#f6f7f9;color:#1b1d21">
<main style="max-width:26em;padding:24px;text-align:center"><h1 style="font-size:1.4em">Сервер готовий</h1>
<p>Натисни кнопку: застосунок відкриється і підключить цей сервер як твій.</p>
<p><a href="${link}" style="display:inline-block;padding:14px 24px;border-radius:12px;background:#3a5bd9;color:#fff;text-decoration:none;font-weight:600">Повернутися в застосунок</a></p>
<p style="font-size:.85em;color:#666">Сторінка працює лише до першого підключення і не довше доби.</p></main></body></html>`;
}

// ---- WebDAV pass-through: for clouds that do not let a browser in (CORS) -----------------------------

export const DAV_METHODS = ['GET', 'HEAD', 'PUT', 'DELETE', 'PROPFIND', 'MKCOL', 'MOVE', 'COPY'];
/** What the app may send through, and what it may read back. */
export const DAV_CORS: Record<string, string> = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': [...DAV_METHODS, 'OPTIONS'].join(', '),
  'access-control-allow-headers': 'authorization, content-type, depth, destination, overwrite, if-match, if-none-match, x-dav-url, x-dav-auth',
  'access-control-expose-headers': 'etag, content-length, content-type, last-modified',
  'access-control-max-age': '86400',
};
/** A file through the server at most this big. */
export const DAV_MAX_BYTES = 50 * 1024 * 1024;

/** Only https addresses without a login inside; null otherwise. */
export function davTarget(raw: string | null): URL | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && !u.username && !u.password ? u : null;
  } catch {
    return null;
  }
}

/** The headers that go on to the cloud: WebDAV ones, and the cloud's own login from x-dav-auth. */
export function davHeaders(get: (name: string) => string | null): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of ['depth', 'content-type', 'destination', 'overwrite', 'if-match', 'if-none-match']) {
    const v = get(h);
    if (v) out[h] = v;
  }
  const auth = get('x-dav-auth');
  if (auth) out.authorization = auth;
  return out;
}

/** Only the owner and members (who use the server as their own) may pass files through. */
export const davAllowed = (who: { role: Role } | null) => !!who && (who.role === 'owner' || who.role === 'member');
