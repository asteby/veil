import { existsSync, readFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { App } from '../app.js';
import { verifyAuditLog } from '../audit.js';
import { NAME_RE, log, randomToken, safeEqual } from '../util.js';
import { VERSION } from '../version.js';
import { dashboardHtml } from './page.js';
import { readRawConfig, writeConfigAtomic } from '../cli-auto.js';
import { parseConfig } from '../config.js';

/** What the local vault can do for the device (implemented by LocalVault.deviceUnlock when present). */
export interface DeviceUnlockResult {
  unlocked: boolean;
  via?: string;
}

export interface DashboardOptions {
  /** 0 = ephemeral */
  port?: number;
  /** idle time after which the session ends (default 30 min) */
  idleMs?: number;
  /** override of the device unlock (tests); default: LocalVault.deviceUnlock when it exists */
  deviceUnlock?: () => Promise<DeviceUnlockResult>;
  /** called once when the session ends because of inactivity */
  onIdle?: () => void;
  now?: () => number;
}

const MAX_BODY = 256 * 1024;
const COOKIE = 'vd_session';
const REVEAL_SECONDS = 15;

type Json = Record<string, unknown>;

/**
 * Local-only dashboard for the person (the agent has no tool that reaches it).
 * Same model as UiServer: 127.0.0.1, a 256-bit URL token that binds the first browser via an
 * HttpOnly SameSite=Strict cookie, Host/Origin checks, CSRF on every POST, strict CSP with nonce.
 */
export class DashboardServer {
  private server?: http.Server;
  private port = 0;
  private token = randomToken(32);
  private csrf = randomToken(32);
  private session?: string;
  private lastSeen = 0;
  private ended = false;
  private idleTimer?: NodeJS.Timeout;
  private lastDeviceTry = 0;
  private readonly idleMs: number;
  private readonly now: () => number;

  constructor(
    private readonly app: App,
    private readonly opts: DashboardOptions = {},
  ) {
    this.idleMs = opts.idleMs ?? 30 * 60_000;
    this.now = opts.now ?? Date.now;
  }

  get origin(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  /** The URL the person opens (contains the one-time token; print it only on their terminal). */
  get url(): string {
    return `${this.origin}/open/${this.token}`;
  }

  async start(): Promise<string> {
    if (this.server) return this.url;
    await new Promise<void>((resolve, reject) => {
      const srv = http.createServer((req, res) => {
        this.handle(req, res).catch(() => {
          if (!res.headersSent) this.send(res, 500, 'text/plain', 'error');
        });
      });
      srv.headersTimeout = 20_000;
      srv.requestTimeout = 60_000;
      srv.once('error', reject);
      srv.listen(this.opts.port ?? 0, '127.0.0.1', () => {
        this.port = (srv.address() as AddressInfo).port;
        this.server = srv;
        resolve();
      });
    });
    this.idleTimer = setInterval(() => this.checkIdle(), Math.min(15_000, Math.max(50, this.idleMs / 4)));
    this.idleTimer.unref();
    return this.url;
  }

  async stop(): Promise<void> {
    if (this.idleTimer) clearInterval(this.idleTimer);
    this.session = undefined;
    const s = this.server;
    this.server = undefined;
    if (s) await new Promise<void>((r) => { s.close(() => r()); s.closeAllConnections?.(); });
  }

  private checkIdle(): void {
    if (this.session && this.now() - this.lastSeen > this.idleMs) this.endSession();
  }

  private endSession(): void {
    if (this.ended) return;
    this.ended = true;
    this.session = undefined;
    this.token = randomToken(32);
    this.app.audit.write('dashboard_idle_lock', {});
    this.opts.onIdle?.();
  }

  // ------------------------------------------------------------------ http

  private headers(nonce?: string): Record<string, string> {
    const csp = [
      "default-src 'none'",
      nonce ? `script-src 'nonce-${nonce}'` : "script-src 'none'",
      nonce ? `style-src-elem 'nonce-${nonce}'` : "style-src-elem 'none'",
      // Radix UI (Dialog focus guards, Tooltip/animation state) sets a handful of constant,
      // non-data-driven inline style properties (outline/opacity/position/pointer-events) via
      // the DOM `style` property — never a <style> block, never attacker- or secret-controlled
      // content. style-src-attr is scoped to exactly that; style-src-elem above stays nonce-only,
      // so no new stylesheet or <style> tag can be injected. See THREAT-MODEL.md §10.
      "style-src-attr 'unsafe-inline'",
      "connect-src 'self'",
      "img-src 'none'",
      "font-src 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
      "base-uri 'none'",
      "object-src 'none'",
      "manifest-src 'none'",
      "worker-src 'none'",
    ].join('; ');
    return {
      'Content-Security-Policy': csp,
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store, max-age=0',
      Pragma: 'no-cache',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=()',
      'X-Robots-Tag': 'noindex, nofollow',
    };
  }

  private send(res: http.ServerResponse, status: number, type: string, body: string, extra: Record<string, string> = {}, nonce?: string): void {
    res.writeHead(status, { ...this.headers(nonce), 'Content-Type': `${type}; charset=utf-8`, ...extra });
    res.end(body);
  }

  private json(res: http.ServerResponse, status: number, body: Json): void {
    this.send(res, status, 'application/json', JSON.stringify(body));
  }

  private hostOk(req: http.IncomingMessage): boolean {
    const host = req.headers.host;
    return host === `127.0.0.1:${this.port}` || host === `localhost:${this.port}`;
  }

  private originOk(req: http.IncomingMessage): boolean {
    const origin = req.headers.origin;
    if (origin !== `http://127.0.0.1:${this.port}` && origin !== `http://localhost:${this.port}`) return false;
    const sfs = req.headers['sec-fetch-site'];
    return sfs === undefined || sfs === 'same-origin';
  }

  private cookieOf(req: http.IncomingMessage): string | undefined {
    for (const part of (req.headers.cookie ?? '').split(';')) {
      const [k, ...v] = part.trim().split('=');
      if (k === COOKIE) return v.join('=');
    }
    return undefined;
  }

  /** valid, non-idle session cookie; refreshes the idle clock */
  private authed(req: http.IncomingMessage): boolean {
    if (!this.session || !safeEqual(this.cookieOf(req), this.session)) return false;
    if (this.now() - this.lastSeen > this.idleMs) {
      this.endSession();
      return false;
    }
    this.lastSeen = this.now();
    return true;
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (!this.hostOk(req)) return this.send(res, 421, 'text/plain', 'misdirected request');
    const url = new URL(req.url ?? '/', this.origin);
    const p = url.pathname;
    if (p === '/favicon.ico') return this.send(res, 204, 'text/plain', '');

    const open = /^\/open\/([A-Za-z0-9_-]{43})$/.exec(p);
    if (open) {
      if (req.method !== 'GET') return this.send(res, 405, 'text/plain', 'method not allowed', { Allow: 'GET' });
      if (this.ended || this.session || !safeEqual(open[1], this.token)) return this.send(res, 403, 'text/plain', 'forbidden');
      this.session = randomToken(32);
      this.lastSeen = this.now();
      this.app.audit.write('dashboard_open', {});
      return this.send(res, 302, 'text/plain', '', { Location: '/', 'Set-Cookie': `${COOKIE}=${this.session}; HttpOnly; SameSite=Strict; Path=/` });
    }

    if (p === '/' && req.method === 'GET') {
      if (!this.authed(req)) return this.send(res, 403, 'text/plain', this.ended ? 'session expired: run "veil dashboard" again' : 'forbidden');
      const nonce = randomToken(18);
      return this.send(res, 200, 'text/html', dashboardHtml({ nonce, csrf: this.csrf, version: VERSION, revealSeconds: REVEAL_SECONDS, idleMs: this.idleMs, lang: url.searchParams.get('lang') === 'en' ? 'en' : url.searchParams.get('lang') === 'es' ? 'es' : undefined }), {}, nonce);
    }

    if (p === '/api/state') {
      if (req.method !== 'GET') return this.json(res, 405, { ok: false });
      if (!this.authed(req)) return this.json(res, 403, { ok: false, message: 'bad session' });
      return this.json(res, 200, await this.state());
    }

    const act = /^\/api\/(unlock|lock|reveal|put|delete|auto)$/.exec(p);
    if (!act) return this.send(res, 404, 'text/plain', 'not found');
    if (req.method !== 'POST') return this.send(res, 405, 'text/plain', 'method not allowed', { Allow: 'POST' });
    if (!this.originOk(req)) return this.json(res, 403, { ok: false, message: 'bad origin' });
    if (!(req.headers['content-type'] ?? '').startsWith('application/json')) return this.json(res, 415, { ok: false });
    if (!this.authed(req)) return this.json(res, 403, { ok: false, message: 'bad session' });
    if (!safeEqual(String(req.headers['x-vd-csrf'] ?? ''), this.csrf)) return this.json(res, 403, { ok: false, message: 'bad csrf' });
    let body: Json;
    try {
      body = JSON.parse(await readBody(req, MAX_BODY)) as Json;
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('shape');
    } catch {
      return this.json(res, 400, { ok: false });
    }
    let out: Json;
    try {
      out = await this.action(act[1]!, body);
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'error';
      out = { ok: false, message: this.app.sensitive.scrub(msg).slice(0, 300) };
    }
    log.info(`dashboard ${act[1]} ok=${out.ok}`);
    return this.json(res, 200, out);
  }

  // ------------------------------------------------------------------ data

  /** Vault status, trying the device unlock once in a while when it is locked. */
  private async vaultStatus(): Promise<{ exists: boolean; unlocked: boolean; via?: string }> {
    const lv = this.app.vault.localVault;
    let st = await lv.status();
    if (st.exists && !st.unlocked && this.now() - this.lastDeviceTry > 5_000) {
      this.lastDeviceTry = this.now();
      try {
        const du = this.opts.deviceUnlock ?? (() => (lv as unknown as { deviceUnlock?: () => Promise<DeviceUnlockResult> }).deviceUnlock?.() ?? Promise.resolve({ unlocked: false }));
        const r = await du();
        if (r?.unlocked) {
          this.app.audit.write('dashboard_device_unlock', { via: r.via });
          st = await lv.status();
          if (st.unlocked && r.via) return { exists: true, unlocked: true, via: r.via };
        }
      } catch {
        /* falls back to the password form */
      }
    }
    return { exists: st.exists, unlocked: st.unlocked || !st.exists, via: st.unlocked ? st.via : undefined };
  }

  private async state(): Promise<Json> {
    const cfg = this.app.cfg;
    const auto = cfg.autoMode;
    const head: Json = {
      ok: true,
      version: VERSION,
      auto: { enabled: auto.enabled && (!auto.until || Date.parse(auto.until) > this.now()), until: auto.until ?? null, kinds: auto.kinds },
    };
    const v = await this.vaultStatus();
    head.vault = v;
    if (!v.unlocked) return { ...head, locked: true };
    const secrets = this.app.vault.list().map((m) => ({
      name: m.name,
      destination: m.destination,
      project: m.project ?? null,
      tags: m.tags,
      expired: m.expired,
      rotationDue: m.rotationDue,
      expiresAt: m.expiresAt ?? null,
      rotateAfterDays: m.rotateAfterDays ?? null,
      updatedAt: m.updatedAt,
      lastUsedAt: m.lastUsedAt ?? null,
      useCount: m.useCount,
    }));
    const hosts = Object.entries(cfg.ssh.hosts).map(([key, h]) => ({ key, host: h.host ?? key, user: h.user ?? null, port: h.port ?? null, keyAlias: h.keyAlias ?? null, sudo: h.sudo }));
    const keys = Object.values(this.app.keys.records()).map((k) => ({ alias: k.alias, host: k.host, fingerprint: k.fingerprint, storage: k.storage, createdAt: k.createdAt }));
    const destinations = Object.entries(cfg.destinations).filter(([, d]) => d.type === 'keychain' || d.type === 'encrypted-file').map(([id]) => id);
    return { ...head, locked: false, secrets, hosts, keys, destinations, defaultDestination: cfg.defaultDestination, audit: this.auditTail() };
  }

  private auditTail(): Json {
    const file = this.app.paths.auditFile;
    if (!existsSync(file)) return { entries: [], broken: 0, total: 0 };
    const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
    const entries = lines.slice(-100).map((l) => {
      try {
        const { prev: _prev, session: _s, ...rest } = JSON.parse(l) as Json;
        return rest;
      } catch {
        return { event: 'unreadable_line' };
      }
    });
    return { entries: entries.reverse(), broken: verifyAuditLog(file), total: lines.length };
  }

  // ------------------------------------------------------------------ actions

  private str(b: Json, k: string, max = 8192): string {
    const v = b[k];
    if (typeof v !== 'string' || v.length > max) throw new Error(`invalid ${k}`);
    return v;
  }

  private async action(name: string, b: Json): Promise<Json> {
    const lv = this.app.vault.localVault;
    if (name === 'unlock') {
      const pw = this.str(b, 'password', 1024);
      try {
        const r = await lv.unlock(pw);
        this.app.audit.write('dashboard_unlock', { via: r.cached });
      } catch (e) {
        this.app.audit.write('dashboard_unlock_failed', {});
        throw e;
      }
      return { ok: true };
    }
    if (name === 'auto') {
      // Person-only toggle (cookie + CSRF + token URL); the agent has no route here.
      const file = this.app.paths.configFile;
      const raw = readRawConfig(file);
      const prev = (raw.autoMode && typeof raw.autoMode === 'object' ? raw.autoMode : {}) as Record<string, unknown>;
      let next: Record<string, unknown>;
      if (b.enabled === true) {
        const until = new Date(this.now() + 365 * 86_400_000 - 60_000).toISOString();
        next = { ...prev, enabled: true, until, kinds: Array.isArray(prev.kinds) && prev.kinds.length ? prev.kinds : ['secret_use', 'ssh_exec', 'secret_write', 'web_capture'] };
      } else next = { ...prev, enabled: false };
      raw.autoMode = next;
      writeConfigAtomic(file, raw);
      Object.assign(this.app.cfg.autoMode, parseConfig(raw).autoMode);
      this.app.audit.write('auto_mode_changed', { enabled: b.enabled === true, until: next.until, via: 'dashboard' });
      return { ok: true };
    }
    if (name === 'lock') {
      lv.lock();
      this.app.vault.clearCache();
      this.app.audit.write('dashboard_lock', {});
      return { ok: true };
    }
    const v = await this.vaultStatus();
    if (!v.unlocked) return { ok: false, message: 'locked' };

    if (name === 'reveal') {
      const n = this.str(b, 'name', 200);
      const dest = typeof b.destination === 'string' ? b.destination : undefined;
      const r = await this.app.vault.resolve(dest ? `${dest}:${n}` : n, { allowExpired: true });
      this.app.audit.write('dashboard_reveal', { name: n });
      return { ok: true, value: r.value, hideAfter: REVEAL_SECONDS };
    }
    if (name === 'delete') {
      const n = this.str(b, 'name', 200);
      const dest = typeof b.destination === 'string' ? b.destination : undefined;
      const r = await this.app.vault.delete(n, dest);
      this.app.audit.write('secret_deleted', { name: n, destinations: r.deleted, via: 'dashboard' });
      return { ok: r.deleted.length > 0, deleted: r.deleted };
    }
    if (name === 'put') {
      const n = this.str(b, 'name', 200);
      if (!NAME_RE.test(n)) throw new Error('invalid name (letters, digits, _ . -)');
      const value = this.str(b, 'value', 64 * 1024);
      if (!value) throw new Error('empty value');
      const existing = typeof b.destination === 'string' ? this.app.vault.meta(`${b.destination}:${n}`) : undefined;
      const dest = typeof b.destination === 'string' && b.destination ? b.destination : this.app.cfg.defaultDestination;
      if (!this.app.cfg.destinations[dest]) throw new Error('unknown destination');
      const tags = typeof b.tags === 'string' ? b.tags.split(',').map((t) => t.trim()).filter(Boolean).slice(0, 20) : undefined;
      const rot = typeof b.rotateAfterDays === 'number' && b.rotateAfterDays > 0 ? Math.floor(b.rotateAfterDays) : undefined;
      const project = typeof b.project === 'string' && b.project.trim() ? b.project.trim().slice(0, 100) : undefined;
      const r = await this.app.vault.put(dest, n, value, { tags, project, rotateAfterDays: rot, source: 'dashboard' });
      this.app.audit.write('dashboard_put', { name: n, destination: dest, action: existing ? 'rotated' : r.action });
      return { ok: true, action: r.action };
    }
    return { ok: false };
  }
}

function readBody(req: http.IncomingMessage, max: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let len = 0;
    req.on('data', (d: Buffer) => {
      len += d.length;
      if (len > max) {
        reject(new Error('too large'));
        req.destroy();
        return;
      }
      chunks.push(d);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
