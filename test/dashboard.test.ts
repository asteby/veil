import { readFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { verifyAuditLog } from '../src/audit.js';
import { DASHBOARD_HELP, runDashboardCli } from '../src/cli-dashboard.js';
import { DashboardServer } from '../src/dashboard/server.js';
import { makeApp, type TestApp } from './helpers.js';

interface Res {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

function req(url: string, opts: { method?: string; headers?: Record<string, string>; body?: unknown } = {}): Promise<Res> {
  const u = new URL(url);
  return new Promise((resolve, reject) => {
    const r = http.request({ host: u.hostname, port: u.port, path: u.pathname + u.search, method: opts.method ?? 'GET', headers: { ...opts.headers, ...(opts.body !== undefined ? { 'Content-Type': 'application/json' } : {}) } }, (res) => {
      let b = '';
      res.on('data', (d) => (b += d));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: b }));
    });
    r.on('error', reject);
    if (opts.body !== undefined) r.write(JSON.stringify(opts.body));
    r.end();
  });
}

const PW = 'correct horse battery staple';
let t: TestApp;
let srv: DashboardServer;
afterEach(async () => {
  await srv?.stop();
  await t?.cleanup();
});

async function setup(opts: { locked?: boolean; device?: boolean } = {}) {
  t = makeApp();
  await t.app.vault.localVault.create(PW, 5);
  if (opts.locked) {
    t.app.vault.localVault.lock();
    t.keychain.data.clear(); // no device-held key
  }
  srv = new DashboardServer(t.app, {
    deviceUnlock: opts.device
      ? async () => {
          await t.app.vault.localVault.unlock(PW, 5);
          return { unlocked: true, via: 'keychain' };
        }
      : undefined,
  });
  const url = await srv.start();
  const open = await req(url);
  const cookie = String(open.headers['set-cookie']?.[0]).split(';')[0]!;
  const html = await req(`${srv.origin}/`, { headers: { Cookie: cookie } });
  const csrf = (JSON.parse(/id="vd-data">([^<]*)</.exec(html.body)![1]!) as { csrf: string }).csrf;
  const post = (p: string, body: unknown, extra: Record<string, string> = {}) => req(`${srv.origin}${p}`, { method: 'POST', body, headers: { Cookie: cookie, Origin: srv.origin, 'X-VD-CSRF': csrf, ...extra } });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const state = async () => JSON.parse((await req(`${srv.origin}/api/state`, { headers: { Cookie: cookie } })).body) as Record<string, any>;
  return { url, open, html, cookie, csrf, post, state };
}

describe('dashboard security', () => {
  it('no cookie -> 403; wrong host -> 421; token binds the first browser only', async () => {
    t = makeApp();
    srv = new DashboardServer(t.app);
    const url = await srv.start();
    expect((await req(`${srv.origin}/`)).status).toBe(403);
    expect((await req(`${srv.origin}/api/state`)).status).toBe(403);
    expect((await req(`${srv.origin}/`, { headers: { Host: 'evil.example' } })).status).toBe(421);
    expect((await req(`${srv.origin}/open/${'A'.repeat(43)}`)).status).toBe(403);
    const first = await req(url);
    expect(first.status).toBe(302);
    expect(String(first.headers['set-cookie'])).toMatch(/HttpOnly; SameSite=Strict/);
    expect((await req(url)).status).toBe(403);
    expect(String(first.headers['content-security-policy'])).toContain("default-src 'none'");
  });

  it('POST needs origin, session and CSRF', async () => {
    const s = await setup();
    expect((await s.post('/api/lock', {})).status).toBe(200);
    expect((await req(`${srv.origin}/api/lock`, { method: 'POST', body: {}, headers: { Cookie: s.cookie, Origin: srv.origin } })).status).toBe(403);
    expect((await s.post('/api/lock', {}, { 'X-VD-CSRF': 'nope' })).status).toBe(403);
    expect((await s.post('/api/lock', {}, { Origin: 'http://evil.example' })).status).toBe(403);
    expect((await req(`${srv.origin}/api/lock`, { method: 'POST', body: {}, headers: { Origin: srv.origin, 'X-VD-CSRF': s.csrf } })).status).toBe(403);
  });

  it('idle session ends and calls onIdle', async () => {
    t = makeApp();
    let now = 1_000_000;
    let idle = 0;
    srv = new DashboardServer(t.app, { idleMs: 60_000, now: () => now, onIdle: () => idle++ });
    const url = await srv.start();
    const open = await req(url);
    const cookie = String(open.headers['set-cookie']?.[0]).split(';')[0]!;
    expect((await req(`${srv.origin}/`, { headers: { Cookie: cookie } })).status).toBe(200);
    now += 61_000;
    expect((await req(`${srv.origin}/`, { headers: { Cookie: cookie } })).status).toBe(403);
    expect(idle).toBe(1);
  });
});

describe('dashboard content', () => {
  it('lists with a device-unlocked vault', async () => {
    const s = await setup({ locked: true, device: true });
    await t.app.vault.put('local', 'API_KEY', 'tok_listing_value_123', { project: 'p1', tags: ['x'] });
    const st = await s.state();
    expect(st.locked).toBe(false);
    expect(st.vault).toMatchObject({ unlocked: true, via: 'keychain' });
    expect(st.secrets.map((x: { name: string }) => x.name)).toEqual(['API_KEY']);
    expect(JSON.stringify(st)).not.toContain('tok_listing_value_123');
    expect(st.audit.broken).toBe(0);
  });

  it('locked and no device unlock -> unlock form path; wrong then right password', async () => {
    const s = await setup({ locked: true });
    expect((await s.state()).locked).toBe(true);
    expect((await s.post('/api/reveal', { name: 'X' })).body).toContain('locked');
    expect(JSON.parse((await s.post('/api/unlock', { password: 'wrong password!!' })).body).ok).toBe(false);
    expect(JSON.parse((await s.post('/api/unlock', { password: PW })).body).ok).toBe(true);
    expect((await s.state()).locked).toBe(false);
    expect(s.html.body).not.toContain(PW);
  });

  it('add / reveal / delete; the value never reaches the audit log or stderr', async () => {
    const s = await setup();
    const VALUE = 'sk_live_dashboard_SECRET_9f8e7d6c';
    const logs: string[] = [];
    const orig = console.error;
    console.error = (...a: unknown[]) => void logs.push(a.join(' '));
    try {
      const put = JSON.parse((await s.post('/api/put', { name: 'DB_PASS', value: VALUE, destination: 'local', tags: 'a, b', project: 'x' })).body);
      expect(put.ok).toBe(true);
      expect((await s.state()).secrets[0]).toMatchObject({ name: 'DB_PASS', tags: ['a', 'b'], project: 'x' });
      const rev = JSON.parse((await s.post('/api/reveal', { name: 'DB_PASS', destination: 'local' })).body);
      expect(rev).toMatchObject({ ok: true, value: VALUE, hideAfter: 15 });
      const del = JSON.parse((await s.post('/api/delete', { name: 'DB_PASS', destination: 'local' })).body);
      expect(del.ok).toBe(true);
      expect((await s.state()).secrets).toEqual([]);
      const bad = JSON.parse((await s.post('/api/put', { name: 'bad name!', value: VALUE })).body);
      expect(bad.ok).toBe(false);
      expect(JSON.stringify(bad)).not.toContain(VALUE);
    } finally {
      console.error = orig;
    }
    const auditFile = path.join(t.home, 'audit.jsonl');
    const audit = readFileSync(auditFile, 'utf8');
    expect(audit).toContain('"event":"dashboard_reveal"');
    expect(audit).toContain('"name":"DB_PASS"');
    expect(audit).not.toContain(VALUE);
    expect(logs.join('\n')).not.toContain(VALUE);
    expect(verifyAuditLog(auditFile)).toBe(0);
    expect((await s.state()).audit.entries.length).toBeGreaterThan(0);
  });
});

describe('cli', () => {
  it('ignores other commands, validates flags', async () => {
    expect(await runDashboardCli(['status'], () => makeApp().app)).toBeUndefined();
    expect(DASHBOARD_HELP).toContain('--no-open');
    expect(await runDashboardCli(['dashboard', '--port', 'abc'], () => makeApp().app)).toBe(2);
  });
});
