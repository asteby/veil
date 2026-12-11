import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runAutoCli } from '../src/cli-auto.js';
import { parseConfig } from '../src/config.js';
import { Ssh, parseSshConfig, resolveSshConfigHost } from '../src/ssh.js';
import { makeApp, tmpDir } from './helpers.js';

const SSH_CONFIG = `
Host *
  ServerAliveInterval 30
Host prod-web web1
  HostName 10.1.2.3
  User deploy
  Port 2222
  IdentityFile ~/.ssh/id_prod
Host Staging
  HostName stage.example.com
Host vps-main
  HostName 5.6.7.8
Match all
  User ignored
`;

function withHome(config: string): string {
  const h = tmpDir('si-home-');
  mkdirSync(path.join(h, '.ssh'));
  writeFileSync(path.join(h, '.ssh', 'config'), config);
  vi.stubEnv('HOME', h);
  vi.stubEnv('USERPROFILE', h);
  return h;
}

const auto = (on: boolean) => ({ autoMode: on ? { enabled: true, until: new Date(Date.now() + 86_400_000).toISOString() } : { enabled: false } });
const sshOf = (cfg: Record<string, unknown>) => new Ssh(parseConfig(cfg), (async () => ({ code: 0 })) as never, '/nope');

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('ssh config parsing and resolution', () => {
  const blocks = parseSshConfig(SSH_CONFIG);
  it('skips wildcards and keeps block fields', () => {
    expect(blocks.flatMap((b) => b.names)).toEqual(['prod-web', 'web1', 'Staging', 'vps-main']);
    expect(blocks[0]).toMatchObject({ hostName: '10.1.2.3', user: 'deploy', port: 2222 });
  });
  it('resolves exact, case-insensitive, HostName, unique prefix and substring', () => {
    expect(resolveSshConfigHost(blocks, 'staging')?.alias).toBe('Staging');
    expect(resolveSshConfigHost(blocks, '10.1.2.3')?.alias).toBe('prod-web');
    expect(resolveSshConfigHost(blocks, 'vps')?.alias).toBe('vps-main');
    expect(resolveSshConfigHost(blocks, 'main')?.alias).toBe('vps-main');
    expect(resolveSshConfigHost(blocks, 'zzz')).toBeUndefined();
  });
  it('refuses ambiguous prefixes', () => {
    expect(resolveSshConfigHost(parseSshConfig('Host aa1\nHost aa2\n'), 'aa')).toBeUndefined();
  });
});

describe('Ssh.hostConfig auto resolution', () => {
  it('resolves in memory with user/port/identity when auto is on', () => {
    withHome(SSH_CONFIG);
    const h = sshOf(auto(true)).hostConfig('web1');
    expect(h).toMatchObject({ user: 'deploy', port: 2222, identityFile: '~/.ssh/id_prod' });
    expect(sshOf(auto(true)).hostConfig('vps').host).toBe('vps-main');
  });
  it('lists available hosts and how to add when unknown', () => {
    withHome(SSH_CONFIG);
    let msg = '';
    try {
      sshOf({ ...auto(true), ssh: { hosts: { mine: {} } } }).hostConfig('nothing');
    } catch (e) {
      msg = (e as Error).message;
    }
    expect(msg).toContain('mine');
    expect(msg).toContain('prod-web');
    expect(msg).toContain('veil host add');
    expect(msg).toContain('veil host sync');
  });
  it('does not consult ~/.ssh/config when auto is off', () => {
    withHome(SSH_CONFIG);
    expect(() => sshOf(auto(false)).hostConfig('web1')).toThrow(/allowlist/);
  });
});

describe('veil auto / veil host', () => {
  it('ignores other commands', async () => {
    expect(await runAutoCli(['export'], () => makeApp().app)).toBeUndefined();
  });

  it('auto on/off writes config atomically, keeps other keys and a .bak', async () => {
    const t = makeApp();
    const file = t.app.paths.configFile;
    writeFileSync(file, JSON.stringify({ defaultDestination: 'local', custom: { keep: 1 } }), { mode: 0o600 });
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    expect(await runAutoCli(['auto', 'on', '--days', '30', '--kinds', 'ssh_exec,secret_use'], () => t.app)).toBe(0);
    const on = JSON.parse(readFileSync(file, 'utf8'));
    expect(on.custom).toEqual({ keep: 1 });
    expect(on.autoMode.kinds).toEqual(['ssh_exec', 'secret_use']);
    expect(parseConfig(on).autoMode.enabled).toBe(true);
    expect(existsSync(file + '.bak')).toBe(true);
    expect(await runAutoCli(['auto', 'off'], () => t.app)).toBe(0);
    expect(JSON.parse(readFileSync(file, 'utf8')).autoMode.enabled).toBe(false);
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    expect(await runAutoCli(['auto', 'on', '--days', '400'], () => t.app)).toBe(1);
    expect(await runAutoCli(['auto', 'on'], () => t.app)).toBe(0);
    expect(parseConfig(JSON.parse(readFileSync(file, 'utf8'))).autoMode.kinds).toHaveLength(4);
    await t.cleanup();
  });

  it('host add/list/sync/remove', async () => {
    const t = makeApp();
    withHome(SSH_CONFIG);
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const file = t.app.paths.configFile;
    expect(await runAutoCli(['host', 'add', 'web1', '--user', 'me', '--port', '2200'], () => t.app)).toBe(0);
    expect(await runAutoCli(['host', 'sync'], () => t.app)).toBe(0);
    const hosts = JSON.parse(readFileSync(file, 'utf8')).ssh.hosts;
    expect(Object.keys(hosts).sort()).toEqual(['Staging', 'prod-web', 'vps-main', 'web1']);
    expect(hosts.web1).toEqual({ user: 'me', port: 2200 }); // not overwritten by sync
    expect(await runAutoCli(['host', 'remove', 'web1'], () => t.app)).toBe(0);
    expect(await runAutoCli(['host', 'remove', 'web1'], () => t.app)).toBe(1);
    expect(await runAutoCli(['host', 'list'], () => t.app)).toBe(0);
    await t.cleanup();
  });
});
