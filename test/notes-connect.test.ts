import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { mergeCodexToml, mergeJsonConfig, runConnectCli, type ConnectEnv } from '../src/cli-connect.js';
import { runHttpServe } from '../src/http-serve.js';
import { looksLikeSecret, notesOf, NotesStore } from '../src/notes.js';
import { createServer } from '../src/server.js';
import { makeApp, prng, randomSecret, tmpDir, type TestApp } from './helpers.js';

describe('notes', () => {
  let t: TestApp;
  afterEach(async () => t?.cleanup());

  it('stores plain usage notes and refuses credentials without echoing them', async () => {
    t = makeApp();
    const st = notesOf(t.app);
    const n = await st.add({ scope: 'host', target: 'prod', text: 'user debian, deploy dir /var/www/x, never restart db' });
    expect(st.list({ scope: 'host', target: 'prod' })).toHaveLength(1);
    expect(st.summary()).toBe('');
    await expect(st.add({ scope: 'global', text: 'token=ghp_abcdefghijklmnopqrstuvwxyz0123456789' })).rejects.toThrow(/credential/);
    await expect(st.add({ scope: 'global', text: '-----BEGIN OPENSSH PRIVATE KEY-----\nabc' })).rejects.toThrow();
    await st.update(n.id, 'updated hint');
    expect(await st.remove(n.id)).toBe(true);
  });

  it('never persists random stored secret values, nor their encodings', async () => {
    t = makeApp();
    const rnd = prng(42);
    const st = notesOf(t.app);
    for (let i = 0; i < 25; i++) {
      const v = randomSecret(rnd);
      if (v.trim().length < 6) continue;
      const name = `S${i}`;
      await t.app.vault.put('local', name, v);
      for (const text of [`use ${v} here`, `b64 ${Buffer.from(v).toString('base64')}`, `hex ${Buffer.from(v).toString('hex')}`]) {
        await expect(st.add({ scope: 'secret', target: name, text })).rejects.toThrow(/Veil|credential/);
      }
    }
    expect(existsSync(path.join(t.home, 'notes.json'))).toBe(false);
  });

  it('flags generated token-like strings', () => {
    const rnd = prng(7);
    const al = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    for (let i = 0; i < 30; i++) {
      let s = '';
      for (let j = 0; j < 40; j++) s += al[Math.floor(rnd() * al.length)];
      expect(looksLikeSecret(`key ${s}`)).toBeTruthy();
    }
    expect(looksLikeSecret('deploy dir /var/www/7leguas-v2 on debian, rotates monthly')).toBeUndefined();
  });

  it('MCP tools, instructions and audit carry no note text', async () => {
    t = makeApp();
    await notesOf(t.app).add({ scope: 'global', text: 'GLOBAL-HINT-ONE' });
    const server = createServer(t.app);
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await server.connect(st);
    const client = new Client({ name: 'c', version: '1' }, { capabilities: {} });
    await client.connect(ct);
    expect(client.getInstructions()).toContain('GLOBAL-HINT-ONE');
    const call = async (name: string, args: Record<string, unknown>) => JSON.parse(((await client.callTool({ name, arguments: args })) as { content: { text: string }[] }).content[0]!.text) as Record<string, unknown>;
    const added = await call('notes_add', { scope: 'host', target: 'prod', text: 'HOSTNOTE never restart db' });
    expect(added.saved).toBe(true);
    const refused = await call('notes_add', { scope: 'host', target: 'prod', text: 'password: hunter2hunter2' });
    expect(String(refused.error)).toContain('note_has_secret');
    expect(JSON.stringify(refused)).not.toContain('hunter2');
    const all = await call('notes_get', {});
    expect(JSON.stringify(all)).toContain('GLOBAL-HINT-ONE');
    expect((await call('notes_get', { scope: 'host', target: 'prod' })).notes).toHaveLength(1);
    expect((await call('secret_list', {})).notes_available).toBe(2);
    const audit = readFileSync(t.app.paths.auditFile, 'utf8');
    expect(audit).not.toContain('HOSTNOTE');
    expect(audit).not.toContain('hunter2');
    expect(await call('notes_remove', { id: added.id as string })).toEqual({ removed: true });
    await client.close();
  });

  it('NotesStore file is JSON under the given path', async () => {
    const d = tmpDir();
    const s = new NotesStore(path.join(d, 'n.json'));
    await s.add({ scope: 'project', target: 'p', text: 'hello' });
    expect(JSON.parse(readFileSync(path.join(d, 'n.json'), 'utf8')).notes).toHaveLength(1);
  });
});

describe('connect', () => {
  const mkEnv = (home: string, claudeCalls: string[][] = []): ConnectEnv => ({
    home,
    platform: 'linux',
    cliPath: '/opt/veil/dist/cli.js',
    has: (b) => b === 'claude',
    runClaude: (a) => {
      claudeCalls.push(a);
      return 0;
    },
  });

  it('merges JSON configs without clobbering, backs up, and is idempotent', async () => {
    const home = tmpDir();
    const f = path.join(home, '.cursor', 'mcp.json');
    mkdirSync(path.dirname(f), { recursive: true });
    writeFileSync(f, JSON.stringify({ mcpServers: { other: { command: 'x' } }, extra: 1 }));
    const env = mkEnv(home);
    expect(await runConnectCli(['connect', 'cursor'], undefined, env)).toBe(0);
    const j = JSON.parse(readFileSync(f, 'utf8'));
    expect(j.mcpServers.other).toEqual({ command: 'x' });
    expect(j.mcpServers.veil.args).toEqual(['/opt/veil/dist/cli.js']);
    expect(j.extra).toBe(1);
    expect(existsSync(`${f}.veil-bak`)).toBe(true);
    const before = readFileSync(f, 'utf8');
    expect(await runConnectCli(['connect', 'cursor'], undefined, env)).toBe(0);
    expect(readFileSync(f, 'utf8')).toBe(before);
    expect(mergeJsonConfig(before, 'cursor', '/opt/veil/dist/cli.js')).toBeUndefined();
  });

  it('--print changes nothing; all connects detected clients; codex toml merges', async () => {
    const home = tmpDir();
    mkdirSync(path.join(home, '.codex'), { recursive: true });
    writeFileSync(path.join(home, '.codex', 'config.toml'), 'model = "x"\n\n[mcp_servers.other]\ncommand = "y"\n');
    const calls: string[][] = [];
    const env = mkEnv(home, calls);
    expect(await runConnectCli(['connect', 'all', '--print'], undefined, env)).toBe(0);
    expect(calls).toHaveLength(0);
    expect(readFileSync(path.join(home, '.codex', 'config.toml'), 'utf8')).not.toContain('veil');
    expect(await runConnectCli(['connect'], undefined, env)).toBe(0);
    expect(calls.some((c) => c.includes('add'))).toBe(true);
    const toml = readFileSync(path.join(home, '.codex', 'config.toml'), 'utf8');
    expect(toml).toContain('model = "x"');
    expect(toml).toContain('[mcp_servers.other]');
    expect(toml).toContain('[mcp_servers.veil]');
    expect(mergeCodexToml(toml, '/opt/veil/dist/cli.js')).toBeUndefined();
    const again = mergeCodexToml(toml, '/new/cli.js')!;
    expect(again.match(/\[mcp_servers\.veil\]/g)).toHaveLength(1);
    expect(again).toContain('/new/cli.js');
    expect(again).toContain('[mcp_servers.other]');
  });

  it('refuses invalid JSON without touching it; unknown client is an error', async () => {
    const home = tmpDir();
    const f = path.join(home, '.gemini', 'settings.json');
    mkdirSync(path.dirname(f), { recursive: true });
    writeFileSync(f, '{ // comment\n}');
    expect(await runConnectCli(['connect', 'gemini'], undefined, mkEnv(home))).toBe(1);
    expect(readFileSync(f, 'utf8')).toBe('{ // comment\n}');
    expect(await runConnectCli(['connect', 'nope'], undefined, mkEnv(home))).toBe(1);
    expect(await runConnectCli(['other'], undefined, mkEnv(home))).toBeUndefined();
  });
});

describe('http serve', () => {
  let t: TestApp;
  afterEach(async () => t?.cleanup());

  it('401 without token, 421 wrong host, 403 bad origin, works with token', async () => {
    t = makeApp();
    const h = await runHttpServe(t.app, { port: 0, announce: false });
    try {
      const tok = readFileSync(h.tokenFile, 'utf8').trim();
      expect(tok.length).toBeGreaterThanOrEqual(43);
      const init = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'x', version: '1' } } };
      const base = { method: 'POST', body: JSON.stringify(init) };
      const hdr = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
      expect((await fetch(h.url, { ...base, headers: hdr })).status).toBe(401);
      expect((await fetch(h.url, { ...base, headers: { ...hdr, authorization: 'Bearer wrong' } })).status).toBe(401);
      expect((await fetch(h.url, { ...base, headers: { ...hdr, authorization: `Bearer ${tok}`, origin: 'https://evil.example' } })).status).toBe(403);
      const status = await new Promise<number>((resolve, reject) => {
        const r = http.request({ host: '127.0.0.1', port: h.port, path: '/mcp', method: 'POST', headers: { host: 'evil.example', authorization: `Bearer ${tok}` } }, (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
        r.on('error', reject);
        r.end('{}');
      });
      expect(status).toBe(421);
      const ok = await fetch(h.url, { ...base, headers: { ...hdr, authorization: `Bearer ${tok}` } });
      expect(ok.status).toBe(200);
      expect(ok.headers.get('access-control-allow-origin')).toBeNull();
      await ok.text();
      if (existsSync(t.app.paths.auditFile)) expect(readFileSync(t.app.paths.auditFile, 'utf8')).not.toContain(tok);
    } finally {
      await h.close();
    }
  });
});
