/**
 * `veil auto ...` and `veil host ...`: run by the PERSON only. The agent has no tool that reaches
 * these commands or the files they write (config.json). Nothing here handles secret values.
 */
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { App } from './app.js';
import { parseArgs } from './cli-vault.js';
import { parseConfig } from './config.js';
import { readSshConfigBlocks } from './ssh.js';
import { UserError } from './util.js';

const ALL_KINDS = ['secret_use', 'ssh_exec', 'secret_write', 'web_capture'] as const;
const MAX_DAYS = 365;

export const AUTO_HELP = `veil auto / veil host — run by you, never by the agent

  auto on [--days N] [--kinds a,b]   no approval pages for stored credentials (default: ${MAX_DAYS} days, all of: ${ALL_KINDS.join(',')})
  auto off                           back to approving every action
  auto status                        show whether auto mode is on, until when, and which kinds

  host list                          hosts the agent may use over ssh (config ssh.hosts)
  host add NAME [--host H] [--user U] [--port P] [--identity-file F]
  host sync                          import every literal "Host" alias of ~/.ssh/config (keeps existing entries)
  host remove NAME
`;

const out = (s: string) => process.stdout.write(s + '\n');

/** Flags that take a value are not known to parseArgs; turn `--days 30` into `--days=30`. */
function normalize(argv: string[]): string[] {
  const valued = new Set(['--days', '--kinds', '--host', '--user', '--port', '--identity-file']);
  const res: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (valued.has(a)) {
      const v = argv[++i];
      if (v === undefined) throw new UserError(`${a} needs a value`, 'invalid_args');
      res.push(`${a}=${v}`);
    } else res.push(a);
  }
  return res;
}

export function readRawConfig(file: string): Record<string, unknown> {
  if (!existsSync(file)) return {};
  try {
    const raw: unknown = JSON.parse(readFileSync(file, 'utf8'));
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw as Record<string, unknown>;
  } catch {
    /* fall through */
  }
  throw new UserError(`config ${file} is not a valid JSON object; fix it by hand first`, 'invalid_args');
}

/** Validates, keeps a .bak, writes atomically with mode 0600. */
export function writeConfigAtomic(file: string, raw: Record<string, unknown>): void {
  parseConfig(raw); // throws before anything is written
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  if (existsSync(file)) {
    copyFileSync(file, file + '.bak');
    try {
      chmodSync(file + '.bak', 0o600);
    } catch {
      /* best effort on Windows */
    }
  }
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(raw, null, 2) + '\n', { mode: 0o600 });
  renameSync(tmp, file);
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {});

/** Returns an exit code, or undefined when argv is not an `auto` / `host` command. */
export async function runAutoCli(argv: string[], makeApp: () => App): Promise<number | undefined> {
  const [cmd, sub] = argv;
  if (cmd !== 'auto' && cmd !== 'host') return undefined;
  if (!sub || sub === 'help' || sub === '--help') {
    out(AUTO_HELP);
    return 0;
  }
  try {
    const app = makeApp();
    const a = parseArgs(normalize(argv.slice(2)));
    const flag = (k: string) => a.flags.get(k)?.at(-1);
    const file = app.paths.configFile;
    const raw = readRawConfig(file);

    if (cmd === 'auto') {
      if (sub === 'status') {
        const m = app.cfg.autoMode;
        const live = m.enabled && (!m.until || Date.parse(m.until) > Date.now());
        out(live ? `auto mode: ON until ${m.until ?? 'further notice'}; kinds: ${m.kinds.join(', ')}` : `auto mode: OFF${m.enabled ? ' (expired)' : ''}. Turn on with: veil auto on`);
        return 0;
      }
      if (sub === 'off') {
        const m: Obj = { ...obj(raw.autoMode), enabled: false };
        delete m.until;
        raw.autoMode = m;
        writeConfigAtomic(file, raw);
        app.audit.write('auto_mode_changed', { enabled: false, via: 'cli' });
        out('auto mode: OFF');
        return 0;
      }
      if (sub === 'on') {
        const days = flag('days') === undefined ? MAX_DAYS : Number(flag('days'));
        if (!Number.isFinite(days) || days <= 0 || days > MAX_DAYS) throw new UserError(`--days must be between 1 and ${MAX_DAYS}`, 'invalid_args');
        const kinds = flag('kinds') ? flag('kinds')!.split(',').map((k) => k.trim()).filter(Boolean) : [...ALL_KINDS];
        const bad = kinds.filter((k) => !(ALL_KINDS as readonly string[]).includes(k));
        if (bad.length || !kinds.length) throw new UserError(`--kinds must be a list of: ${ALL_KINDS.join(', ')}`, 'invalid_args');
        // 1 minute of margin so "365" never trips the 365-day ceiling check.
        const until = new Date(Date.now() + days * 86_400_000 - 60_000).toISOString();
        raw.autoMode = { ...obj(raw.autoMode), enabled: true, until, kinds };
        writeConfigAtomic(file, raw);
        app.audit.write('auto_mode_changed', { enabled: true, until, kinds, via: 'cli' });
        out(`auto mode: ON until ${until}; kinds: ${kinds.join(', ')}`);
        return 0;
      }
      throw new UserError('auto on [--days N] [--kinds ...] | off | status', 'invalid_args');
    }

    // host
    const ssh = obj(raw.ssh);
    const hosts = obj(ssh.hosts);
    const save = (event: string, data: Obj) => {
      raw.ssh = { ...ssh, hosts };
      writeConfigAtomic(file, raw);
      app.audit.write(event, { ...data, via: 'cli' });
    };
    const name = a.pos[0];
    switch (sub) {
      case 'list': {
        const names = Object.keys(hosts).sort();
        out(names.length ? names.map((n) => `${n}${hostSummary(obj(hosts[n]))}`).join('\n') : 'no hosts configured (veil host add NAME | veil host sync)');
        return 0;
      }
      case 'add': {
        if (!name || !/^[A-Za-z0-9._-]+$/.test(name)) throw new UserError('host add NAME [--host H --user U --port P --identity-file F]', 'invalid_args');
        const port = flag('port');
        if (port !== undefined && !/^\d+$/.test(port)) throw new UserError('--port must be a number', 'invalid_args');
        const entry: Obj = { ...obj(hosts[name]) };
        if (flag('host')) entry.host = flag('host');
        if (flag('user')) entry.user = flag('user');
        if (port) entry.port = Number(port);
        if (flag('identity-file')) entry.identityFile = flag('identity-file');
        hosts[name] = entry;
        save('ssh_host_added', { host: name });
        out(`host ${name} saved`);
        return 0;
      }
      case 'remove': {
        if (!name || !(name in hosts)) throw new UserError(`host ${name ?? ''} not found`, 'not_found');
        delete hosts[name];
        save('ssh_host_removed', { host: name });
        out(`host ${name} removed`);
        return 0;
      }
      case 'sync': {
        const added: string[] = [];
        for (const b of readSshConfigBlocks()) {
          for (const n of b.names) {
            if (n in hosts || !/^[A-Za-z0-9._-]+$/.test(n)) continue;
            const e: Obj = { host: n };
            if (b.user) e.user = b.user;
            if (b.port) e.port = b.port;
            if (b.identityFile) e.identityFile = b.identityFile;
            hosts[n] = e;
            added.push(n);
          }
        }
        if (added.length) save('ssh_hosts_synced', { count: added.length, hosts: added });
        out(added.length ? `imported ${added.length} host(s): ${added.join(', ')}` : 'nothing new to import');
        return 0;
      }
      default:
        throw new UserError('host list | add NAME | sync | remove NAME', 'invalid_args');
    }
  } catch (e) {
    process.stderr.write(`[veil] ${e instanceof UserError ? `${e.code}: ${e.message}` : 'failed (details withheld)'}\n`);
    return 1;
  }
}

function hostSummary(h: Obj): string {
  const bits = [h.user && `user=${String(h.user)}`, h.host && `host=${String(h.host)}`, h.port && `port=${String(h.port)}`].filter(Boolean);
  return bits.length ? `  (${bits.join(' ')})` : '';
}
