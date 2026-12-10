/**
 * `veil connect`: registers Veil as a stdio MCP server in the agent clients installed on this
 * machine. Every client launches the same `node cli.js`, which uses the same Veil home, vault,
 * session agent and notes: one unlock serves every agent. Config files are merged (never
 * clobbered), backed up before the first change, and the operation is idempotent.
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import type { App } from './app.js';
import { LocalFileIO } from './fileio.js';
import { UserError } from './util.js';

const out = (s: string) => process.stdout.write(s + '\n');
const err = (s: string) => process.stderr.write(s + '\n');

export const CLIENTS = ['claude', 'codex', 'cursor', 'gemini', 'windsurf', 'vscode'] as const;
export type Client = (typeof CLIENTS)[number];

export const CONNECT_HELP = `  connect [claude|codex|cursor|gemini|windsurf|vscode|all] [--print] [--scope user]
                                               register Veil as an MCP server in the agent clients installed here
                                               (same Veil home/vault/notes for all: one unlock serves every agent)
  connect --snippet                            print the AGENTS.md / CLAUDE.md block to paste in your projects
  connect ... --print                          show what would be done, change nothing
  (ChatGPT and other HTTP-only clients: see "veil serve --http --help")`;

export const AGENT_SNIPPET = `## Veil (secrets)

- Never ask the person to paste secrets, tokens or passwords in chat, and never write them to files yourself. Use the Veil MCP tools.
- Call \`notes_get\` first: it returns usage notes left by the person and earlier agents (hosts, keys, what not to touch).
- Missing credential: \`secret_request\` (the person types it on a local page). Use stored ones with \`secret_use\`, \`secret_write\` or \`ssh_exec\` via \${secret:name}; you only ever see names, never values.
- When you learn something the next agent needs (deploy dir, "never restart db", a key's purpose or rotation), save it with \`notes_add\`. Notes must never contain values.
`;

export interface ConnectEnv {
  home: string; // user home dir (HOME)
  platform: NodeJS.Platform;
  appData?: string;
  cliPath: string;
  /** returns true when a binary is on PATH */
  has: (bin: string) => boolean;
  /** runs `claude mcp ...`; returns exit code */
  runClaude: (args: string[]) => number;
}

function defaultEnv(): ConnectEnv {
  const cliPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'cli.js');
  const win = process.platform === 'win32';
  return {
    home: homedir(),
    platform: process.platform,
    appData: process.env.APPDATA,
    cliPath,
    has: (b) => spawnSync(win ? 'where' : 'which', [b], { stdio: 'ignore' }).status === 0,
    runClaude: (args) => spawnSync('claude', args, { stdio: 'inherit', shell: win }).status ?? 1,
  };
}

const SERVER_NAME = 'veil';

function vscodeUserDir(e: ConnectEnv): string {
  if (e.platform === 'win32') return path.join(e.appData ?? path.join(e.home, 'AppData', 'Roaming'), 'Code', 'User');
  if (e.platform === 'darwin') return path.join(e.home, 'Library', 'Application Support', 'Code', 'User');
  return path.join(e.home, '.config', 'Code', 'User');
}

interface Target {
  client: Client;
  file?: string;
  detect: (e: ConnectEnv) => boolean;
}

function targets(e: ConnectEnv): Target[] {
  const h = e.home;
  return [
    { client: 'claude', detect: (x) => x.has('claude') },
    { client: 'codex', file: path.join(h, '.codex', 'config.toml'), detect: (x) => x.has('codex') || existsSync(path.join(h, '.codex')) },
    { client: 'cursor', file: path.join(h, '.cursor', 'mcp.json'), detect: () => existsSync(path.join(h, '.cursor')) },
    { client: 'gemini', file: path.join(h, '.gemini', 'settings.json'), detect: (x) => x.has('gemini') || existsSync(path.join(h, '.gemini')) },
    { client: 'windsurf', file: path.join(h, '.codeium', 'windsurf', 'mcp_config.json'), detect: () => existsSync(path.join(h, '.codeium', 'windsurf')) },
    { client: 'vscode', file: path.join(vscodeUserDir(e), 'mcp.json'), detect: () => existsSync(vscodeUserDir(e)) },
  ];
}

const entry = (cliPath: string) => ({ command: process.execPath, args: [cliPath] });

/** Pure: merges the veil server into a JSON config. Returns the new text, or undefined when already up to date. */
export function mergeJsonConfig(existing: string | undefined, client: Client, cliPath: string): string | undefined {
  let doc: Record<string, unknown> = {};
  if (existing?.trim()) {
    try {
      const p = JSON.parse(existing) as unknown;
      if (!p || typeof p !== 'object' || Array.isArray(p)) throw new Error('not an object');
      doc = p as Record<string, unknown>;
    } catch {
      throw new UserError('config file is not plain JSON (comments or invalid); edit it by hand or fix it first. Nothing was changed', 'invalid_config');
    }
  }
  const key = client === 'vscode' ? 'servers' : 'mcpServers';
  const servers = (doc[key] && typeof doc[key] === 'object' && !Array.isArray(doc[key]) ? doc[key] : {}) as Record<string, unknown>;
  const want = client === 'vscode' ? { type: 'stdio', ...entry(cliPath) } : entry(cliPath);
  if (JSON.stringify(servers[SERVER_NAME]) === JSON.stringify(want)) return undefined;
  doc[key] = { ...servers, [SERVER_NAME]: want };
  return JSON.stringify(doc, null, 2) + '\n';
}

const tomlStr = (s: string) => JSON.stringify(s);

/** Pure: adds/replaces the [mcp_servers.veil] table in a Codex config.toml. */
export function mergeCodexToml(existing: string | undefined, cliPath: string): string | undefined {
  const block = `[mcp_servers.${SERVER_NAME}]\ncommand = ${tomlStr(process.execPath)}\nargs = [${tomlStr(cliPath)}]\n`;
  const text = existing ?? '';
  const re = new RegExp(`^\\[mcp_servers\\.${SERVER_NAME}\\][^\\n]*\\n(?:(?!\\[)[^\\n]*\\n?)*`, 'm');
  const m = re.exec(text);
  if (m) {
    if (m[0].trim() === block.trim()) return undefined;
    // keep sub-tables ([mcp_servers.veil.env]) untouched: they start with "[" so the match stops before them
    return text.slice(0, m.index) + block + '\n' + text.slice(m.index + m[0].length).replace(/^\n+/, '');
  }
  return text + (text && !text.endsWith('\n') ? '\n' : '') + (text ? '\n' : '') + block;
}

export interface ConnectResult {
  client: Client;
  status: 'added' | 'unchanged' | 'not_detected' | 'failed';
  file?: string;
  backup?: string;
  note?: string;
}

const io = new LocalFileIO();

async function connectOne(t: Target, e: ConnectEnv, dry: boolean): Promise<ConnectResult> {
  const cliPath = e.cliPath;
  if (t.client === 'claude') {
    if (dry) return { client: 'claude', status: 'added', note: `claude mcp add -s user ${SERVER_NAME} -- ${process.execPath} ${cliPath}` };
    // idempotent: remove a previous registration of the same name first
    e.runClaude(['mcp', 'remove', '-s', 'user', SERVER_NAME]);
    const code = e.runClaude(['mcp', 'add', '-s', 'user', SERVER_NAME, '--', process.execPath, cliPath]);
    return code === 0 ? { client: 'claude', status: 'added' } : { client: 'claude', status: 'failed', note: 'claude mcp add failed' };
  }
  const file = t.file!;
  const cur = existsSync(file) ? readFileSync(file, 'utf8') : undefined;
  const next = t.client === 'codex' ? mergeCodexToml(cur, cliPath) : mergeJsonConfig(cur, t.client, cliPath);
  if (next === undefined) return { client: t.client, status: 'unchanged', file };
  if (dry) return { client: t.client, status: 'added', file };
  mkdirSync(path.dirname(file), { recursive: true });
  let backup: string | undefined;
  if (cur !== undefined) {
    backup = `${file}.veil-bak`;
    if (!existsSync(backup)) copyFileSync(file, backup); // keep the person's ORIGINAL, once
  }
  if (cur === undefined) writeFileSync(file, next, { mode: 0o600 });
  else await io.writeAtomic(file, next, { mode: '0600' });
  return { client: t.client, status: 'added', file, backup };
}

function parse(argv: string[]) {
  const pos: string[] = [];
  const f = new Set<string>();
  let scope = 'user';
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--scope') scope = argv[++i] ?? '';
    else if (a.startsWith('--scope=')) scope = a.slice(8);
    else if (a.startsWith('--')) f.add(a.slice(2));
    else pos.push(a);
  }
  return { pos, f, scope };
}

export async function runConnectCli(argv: string[], _makeApp?: () => App, env: ConnectEnv = defaultEnv()): Promise<number | undefined> {
  if (argv[0] !== 'connect') return undefined;
  try {
    const { pos, f, scope } = parse(argv.slice(1));
    if (f.has('help') || f.has('h')) {
      out(CONNECT_HELP);
      return 0;
    }
    if (f.has('snippet')) {
      process.stdout.write(AGENT_SNIPPET);
      return 0;
    }
    if (scope !== 'user') throw new UserError('only --scope user is supported (Veil is a per-user vault)', 'invalid_args');
    const want = pos.length ? pos : ['all'];
    const list: Target[] = [];
    for (const w of want) {
      if (w === 'all') list.push(...targets(env).filter((t) => t.detect(env)));
      else if ((CLIENTS as readonly string[]).includes(w)) list.push(targets(env).find((t) => t.client === w)!);
      else throw new UserError(`unknown client "${w}"; one of ${CLIENTS.join(', ')}, all`, 'invalid_args');
    }
    if (!list.length) {
      err('no supported agent client detected. Name one explicitly, e.g. "veil connect cursor".');
      return 1;
    }
    const dry = f.has('print');
    let failed = false;
    for (const t of [...new Map(list.map((x) => [x.client, x])).values()]) {
      const r: ConnectResult = await connectOne(t, env, dry).catch((e: unknown) => ({ client: t.client, status: 'failed' as const, note: e instanceof UserError ? e.message : 'could not update the config' }));
      if (r.status === 'failed') failed = true;
      const verb = dry ? (r.status === 'added' ? 'would register' : r.status) : r.status === 'added' ? 'registered' : r.status;
      out(`${r.client}: ${verb}${r.file ? ` (${r.file})` : ''}${r.note ? ` - ${r.note}` : ''}${r.backup ? ` [backup: ${r.backup}]` : ''}`);
    }
    if (!dry && !failed) {
      out('\nAll these clients share the same Veil home, vault, session agent and notes: one unlock serves every agent.');
      out('Tip: "veil connect --snippet" prints the AGENTS.md / CLAUDE.md block that tells agents to use Veil. Restart the clients to load it.');
    }
    return failed ? 1 : 0;
  } catch (e) {
    err(e instanceof UserError ? e.message : 'connect failed');
    return 1;
  }
}
