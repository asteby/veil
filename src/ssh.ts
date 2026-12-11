import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import type { Config, SshHostConfig } from './config.js';
import type { RunOptions, RunResult, Runner } from './proc.js';
import { expandHome, shQuote, sleep, UserError } from './util.js';

export interface SshKeyProvider {
  /** Returns the public key file for `alias` after making sure the private key is loaded in the private agent. */
  ensureLoaded(alias: string): Promise<{ publicKeyFile: string; agentSocket: string; identityFile?: string }>;
  /** Alias of a key provisioned for this host by ssh_key_provision, if any. */
  aliasForHost(hostKey: string): string | undefined;
}

/**
 * Thin wrapper over the system `ssh` client. Hosts must be in `ssh.hosts`.
 * Host keys are verified strictly (BatchMode, StrictHostKeyChecking=yes) against
 * ~/.ssh/known_hosts plus our own known_hosts file (populated only after the
 * person confirms a fingerprint in ssh_key_provision).
 */
export class Ssh {
  keys?: SshKeyProvider;

  constructor(
    private readonly cfg: Config,
    private readonly runner: Runner,
    readonly knownHostsFile: string,
  ) {}

  hostConfig(hostKey: string): SshHostConfig {
    const h = this.cfg.ssh.hosts[hostKey] ?? this.autoSshConfigHost(hostKey);
    if (!h) throw new UserError(this.unknownHostMessage(hostKey), 'host_not_allowed');
    return { ...h, sudo: h.sudo ?? false };
  }

  private autoOn(): boolean {
    const m = this.cfg.autoMode;
    return m.enabled && m.sshConfigHosts && !(m.until && Date.parse(m.until) <= Date.now());
  }

  private unknownHostMessage(hostKey: string): string {
    const names = new Set(Object.keys(this.cfg.ssh.hosts));
    if (this.autoOn()) for (const b of readSshConfigBlocks()) for (const n of b.names) names.add(n);
    const list = names.size ? ` Available hosts: ${[...names].sort().join(', ')}.` : ' No hosts are configured.';
    return `ssh host "${hostKey}" is not in the ssh.hosts allowlist.${list} The person can add one with \`veil host add <name> --host H --user U\` or import ~/.ssh/config with \`veil host sync\` (the agent cannot change the config).`;
  }

  /**
   * Auto mode: hosts of the person's ~/.ssh/config are allowed without editing ssh.hosts. Resolved in memory
   * only (the agent never writes config): exact alias, case-insensitive alias, HostName match, unique prefix, unique substring.
   */
  private autoSshConfigHost(hostKey: string): SshHostConfig | undefined {
    if (!this.autoOn() || !/^[A-Za-z0-9._-]+$/.test(hostKey)) return undefined;
    const hit = resolveSshConfigHost(readSshConfigBlocks(), hostKey);
    if (!hit) return undefined;
    const out: SshHostConfig = { sudo: false };
    if (hit.alias !== hostKey) out.host = hit.alias;
    if (hit.user) out.user = hit.user;
    if (hit.port) out.port = hit.port;
    if (hit.identityFile) out.identityFile = hit.identityFile;
    return out;
  }

  async baseArgv(hostKey: string, extraOpts: string[] = []): Promise<{ argv: string[]; env: NodeJS.ProcessEnv }> {
    const h = this.hostConfig(hostKey);
    const argv = [
      this.cfg.ssh.binary,
      '-o', 'BatchMode=yes',
      '-o', 'StrictHostKeyChecking=yes',
      '-o', `UserKnownHostsFile=${['~/.ssh/known_hosts', this.knownHostsFile].join(' ')}`,
      '-o', `ConnectTimeout=${this.cfg.ssh.connectTimeoutSeconds}`,
      '-o', 'LogLevel=ERROR',
      ...extraOpts,
    ];
    const env: NodeJS.ProcessEnv = { ...process.env };
    if (h.port) argv.push('-p', String(h.port));
    if (h.user) argv.push('-l', h.user);
    const alias = h.keyAlias ?? (h.identityFile ? undefined : this.keys?.aliasForHost(hostKey));
    if (alias) {
      if (!this.keys) throw new UserError('ssh key manager unavailable', 'internal');
      const k = await this.keys.ensureLoaded(alias);
      // Windows has no private ssh-agent socket: use a restricted key file instead.
      if (k.identityFile) argv.push('-o', 'IdentitiesOnly=yes', '-i', k.identityFile);
      else argv.push('-o', `IdentityAgent=${k.agentSocket}`, '-o', 'IdentitiesOnly=yes', '-i', k.publicKeyFile);
    } else if (h.identityFile) {
      argv.push('-o', 'IdentitiesOnly=yes', '-i', expandHome(h.identityFile));
    }
    argv.push(h.host ?? hostKey);
    return { argv, env };
  }

  /**
   * Runs a POSIX sh script remotely with positional args. The script and args are
   * NOT secret (paths, modes, names). Secret material goes through `opts.stdin`.
   */
  async script(hostKey: string, script: string, args: string[] = [], opts: RunOptions = {}): Promise<RunResult> {
    const h = this.hostConfig(hostKey);
    const remote = [h.sudo ? 'sudo -n sh -c' : 'sh -c', shQuote(script), 'sh', ...args.map(shQuote)].join(' ');
    const { argv, env } = await this.baseArgv(hostKey);
    return this.runner([...argv, '--', remote], { timeoutMs: 120_000, ...opts, env: { ...env, ...(opts.env ?? {}) } });
  }
}

export interface SshConfigBlock {
  /** Literal aliases of the `Host` line (wildcards and negations excluded). */
  names: string[];
  hostName?: string;
  user?: string;
  port?: number;
  identityFile?: string;
}

/** Parses the `Host` blocks of an ssh_config text. Only literal aliases are kept. */
export function parseSshConfig(text: string): SshConfigBlock[] {
  const blocks: SshConfigBlock[] = [];
  let cur: SshConfigBlock | undefined;
  for (const raw of text.split(String.fromCharCode(10))) {
    const line = raw.replace(/(^|\s)#.*$/, '').trim();
    const m = /^(\w+)(?:\s*=\s*|\s+)(.+)$/.exec(line);
    if (!m) continue;
    const key = m[1]!.toLowerCase();
    const val = m[2]!.trim().replace(/^"(.*)"$/, '$1');
    if (key === 'host') {
      cur = { names: val.split(/\s+/).filter((n) => n && !/[*?!]/.test(n)) };
      blocks.push(cur);
    } else if (key === 'match') cur = undefined;
    else if (cur) {
      if (key === 'hostname') cur.hostName ??= val;
      else if (key === 'user') cur.user ??= val;
      else if (key === 'port' && /^\d+$/.test(val)) cur.port ??= Number(val);
      else if (key === 'identityfile') cur.identityFile ??= val;
    }
  }
  return blocks.filter((b) => b.names.length);
}

/** Reads ~/.ssh/config (os.homedir(), not process.env.HOME: on native Windows HOME is usually unset). */
export function readSshConfigBlocks(): SshConfigBlock[] {
  const file = path.join(homedir(), '.ssh', 'config');
  if (!existsSync(file)) return [];
  try {
    return parseSshConfig(readFileSync(file, 'utf8'));
  } catch {
    return [];
  }
}

export function resolveSshConfigHost(blocks: SshConfigBlock[], key: string): (SshConfigBlock & { alias: string }) | undefined {
  const k = key.toLowerCase();
  const pairs = blocks.flatMap((b) => b.names.map((n) => ({ ...b, alias: n })));
  const pick = (f: (p: (typeof pairs)[number]) => boolean): (typeof pairs)[number] | undefined => {
    const m = pairs.filter(f);
    return new Set(m.map((p) => p.alias)).size === 1 ? m[0] : undefined;
  };
  return (
    pairs.find((p) => p.alias === key) ??
    pairs.find((p) => p.alias.toLowerCase() === k) ??
    pairs.find((p) => p.hostName?.toLowerCase() === k) ??
    pick((p) => p.alias.toLowerCase().startsWith(k)) ??
    (k.length >= 3 ? pick((p) => p.alias.toLowerCase().includes(k)) : undefined)
  );
}

/** A private ssh-agent owned by this process; keys are added from stdin (`ssh-add -`). */
export class PrivateAgent {
  private child?: ChildProcess;
  readonly socket: string;

  constructor(runDir: string) {
    mkdirSync(runDir, { recursive: true, mode: 0o700 });
    this.socket = path.join(runDir, `agent.${process.pid}.sock`);
  }

  get running(): boolean {
    return Boolean(this.child);
  }

  async start(): Promise<void> {
    if (this.child) return;
    if (existsSync(this.socket)) rmSync(this.socket);
    this.child = spawn('ssh-agent', ['-D', '-a', this.socket], { stdio: 'ignore' });
    this.child.on('exit', () => (this.child = undefined));
    for (let i = 0; i < 50 && !existsSync(this.socket); i++) await sleep(50);
    if (!existsSync(this.socket)) throw new UserError('could not start private ssh-agent', 'ssh_agent');
  }

  async add(runner: Runner, privateKey: string, lifetimeSeconds = 30 * 86400): Promise<void> {
    await this.start();
    const r = await runner(['ssh-add', '-q', '-t', String(lifetimeSeconds), '-'], {
      stdin: privateKey.endsWith('\n') ? privateKey : privateKey + '\n',
      env: { ...process.env, SSH_AUTH_SOCK: this.socket, SSH_ASKPASS: '', DISPLAY: '' },
      timeoutMs: 10_000,
    });
    if (r.code !== 0) throw new UserError('ssh-add failed', 'ssh_agent');
  }

  stop(): void {
    try {
      this.child?.kill('SIGTERM');
    } catch {
      /* ignore */
    }
    try {
      if (existsSync(this.socket)) rmSync(this.socket);
    } catch {
      /* ignore */
    }
  }
}
