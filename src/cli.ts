#!/usr/bin/env node
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { App } from './app.js';
import { verifyAuditLog } from './audit.js';
import { resolvePaths, loadConfig } from './config.js';
import { createServer, VERSION } from './server.js';
import { runVaultCli, VAULT_HELP } from './cli-vault.js';
import { runSetupCli, SETUP_HELP } from './cli-setup.js';
import { runAutoCli, AUTO_HELP } from './cli-auto.js';
import { runRecoverCli, RECOVER_HELP } from './cli-recover.js';
import { runDashboardCli } from './cli-dashboard.js';
import { runConnectCli } from './cli-connect.js';
import { runNotesCli } from './cli-notes.js';
import { runHttpServe } from './http-serve.js';
import { agentRequest, agentSocketPath } from './crypto/keysource.js';
import { bannerAscii, box, colorEnabled, ok, paint, table, warn } from './brand.js';

type Runner = (argv: string[], makeApp: () => App) => Promise<number | undefined>;

async function httpServe(argv: string[]): Promise<number> {
  const val = (k: string) => {
    const i = argv.indexOf(k);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const port = val('--port');
  const app = new App();
  const handle = await runHttpServe(app, { port: port ? Number(port) : undefined, tokenFile: val('--token-file') });
  const stop = () => void handle.close();
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  await handle.closed;
  await app.shutdown().catch(() => undefined);
  return 0;
}

const sec = (t: string, c: boolean) => paint.bold(paint.teal(t, c), c);
function group(title: string, rows: string[][], c: boolean): string {
  return `${sec(title, c)}\n${table(rows.map(([a, b]) => ['  ' + paint.cyan(a!, c), paint.dim(b!, c)]))}`;
}

export function coreHelp(c: boolean = colorEnabled()): string {
  return [
    bannerAscii(c),
    '',
    paint.dim('usage: veil <command> [options]      (no command = MCP server on stdio)', c),
    '',
    group('Start', [['init', 'working setup, nothing installed'], ['unlock', "create/unlock Veil's encrypted store"], ['dashboard', 'local page: secrets, hosts, access'], ['connect', 'wire Veil into your AI client']], c),
    '',
    group('Agents', [['connect', 'register Veil with Claude, Cursor, ...'], ['serve [--http]', 'MCP over stdio (default) or HTTP'], ['notes', 'private notes the agent can use']], c),
    '',
    group('Access', [['auto on|off|status', 'let the agent act without asking, for a while'], ['host add|list|rm', 'SSH hosts the agent may reach']], c),
    '',
    group('Recovery', [['recover', 'forgotten master password']], c),
    '',
    group('Inspect', [['status', 'one-screen summary'], ['about', 'version, license, links']], c),
    '',
    group('Diagnostics', [['doctor [--json]', 'diagnose what Veil needs (read-only)'], ['check-config', 'which config/destinations are loaded'], ['verify-audit', 'check the hash chain of the audit log']], c),
    '',
    `${sec('Setup', c)}\n${SETUP_HELP}`,
    '',
    `${sec('Vault, sync and env', c)}\n${VAULT_HELP}`,
    '',
    `${sec('Auto mode and hosts', c)}\n${AUTO_HELP}`,
    '',
    `${sec('Recover', c)}\n${RECOVER_HELP}`,
    '',
    paint.dim('"veilform" is kept as an alias of this command. --version | help', c),
  ].join('\n');
}

function aboutText(c: boolean): string {
  return [
    bannerAscii(c),
    '',
    'MCP server that lets an AI agent request, store and use credentials',
    'without ever seeing their values.',
    '',
    table([
      ['  license', 'MIT'],
      ['  repo', 'https://github.com/asteby/veil'],
      ['  node', process.version],
      ['  platform', `${process.platform}/${process.arch}`],
    ]),
  ].join('\n');
}

async function statusText(c: boolean): Promise<string> {
  const app = new App();
  const cfg = app.cfg;
  const lv = await app.vault.localVault.status().catch(() => undefined);
  const am = cfg.autoMode;
  const until = am.until ? new Date(am.until) : undefined;
  const active = am.enabled && (!until || until.getTime() > Date.now());
  let agent = false;
  try {
    agent = Boolean((await agentRequest(agentSocketPath(app.paths.home), { op: 'ping' }, 1000)).ok);
  } catch {
    agent = false;
  }
  const vault = !lv ? warn('unknown', c) : !lv.exists ? warn('not created (veil unlock)', c) : lv.unlocked ? ok(`unlocked via ${lv.via ?? '?'}${lv.entries !== undefined ? `, ${lv.entries} entries` : ''}`, c) : warn('locked (veil unlock)', c);
  const rows: string[][] = [
    ['version', VERSION],
    ['home', app.paths.home],
    ['vault', vault],
    ['auto mode', active ? warn(`on until ${until?.toISOString() ?? '?'} (${am.kinds.join(', ')})`, c) : ok(am.enabled ? 'expired' : 'off', c)],
    ['ssh hosts', String(Object.keys(cfg.ssh.hosts).length)],
    ['destinations', Object.keys(cfg.destinations).join(', ') || '(none)'],
    ['agent', agent ? ok('running', c) : paint.dim('not running', c)],
  ];
  app.vault.clearCache();
  app.keys.stop();
  return `${bannerAscii(c)}\n\n${box(table(rows.map(([k, v]) => [paint.dim(k!, c), v!])).split('\n'))}\n`;
}

async function main(): Promise<void> {
  const arg = process.argv[2];
  const argv = process.argv.slice(2);
  if (arg === '--version' || arg === '-v') {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (arg === 'check-config') {
    const paths = resolvePaths();
    const cfg = loadConfig(paths);
    process.stdout.write(
      JSON.stringify(
        { config: paths.configFile, home: paths.home, destinations: Object.keys(cfg.destinations), ssh_hosts: Object.keys(cfg.ssh.hosts), databases: Object.keys(cfg.databases), web_sites: Object.keys(cfg.web.sites), write_targets: cfg.writeTargets.length },
        null,
        2,
      ) + '\n',
    );
    return;
  }
  if (arg === 'verify-audit') {
    const bad = verifyAuditLog(resolvePaths().auditFile);
    process.stdout.write(bad ? `audit log broken at line ${bad}\n` : 'audit log OK\n');
    process.exitCode = bad ? 1 : 0;
    return;
  }
  if (arg === 'help' || arg === '--help' || arg === '-h') {
    process.stdout.write(`${coreHelp()}\n`);
    return;
  }
  if (arg === 'about') {
    process.stdout.write(`${aboutText(colorEnabled())}\n`);
    return;
  }
  if (arg === 'status') {
    process.stdout.write(await statusText(colorEnabled()));
    return;
  }
  if (arg === 'serve' && argv.includes('--http')) {
    process.exitCode = await httpServe(argv.slice(1));
    return;
  }
  // Banner only for interactive commands, on stderr (never stdout, never in serve).
  if (arg && ['init', 'unlock', 'dashboard', 'connect', 'recover'].includes(arg) && process.stdin.isTTY && process.stderr.isTTY && !argv.includes('--json')) {
    process.stderr.write(`${bannerAscii(colorEnabled(process.stderr))}\n\n`);
  }
  const runners: Runner[] = [];
  if (arg === 'auto' || arg === 'host') runners.push(runAutoCli);
  if (arg === 'recover') runners.push(runRecoverCli);
  if (arg === 'dashboard') runners.push(runDashboardCli);
  if (arg === 'connect') runners.push(runConnectCli);
  if (arg === 'notes') runners.push(runNotesCli);
  runners.push(runSetupCli, runVaultCli);
  for (const run of runners) {
    const code = await run(argv, () => new App());
    if (code !== undefined) {
      process.exitCode = code;
      return;
    }
  }
  if (arg && arg !== 'serve') {
    process.stderr.write(`unknown command ${arg}; try "veil help"\n`);
    process.exitCode = 2;
    return;
  }
  const app = new App();
  const server = createServer(app);
  const transport = new StdioServerTransport();
  let closing = false;
  const close = async () => {
    if (closing) return;
    closing = true;
    await app.shutdown().catch(() => undefined);
    await server.close().catch(() => undefined);
    process.exit(0);
  };
  process.on('SIGINT', close);
  process.on('SIGTERM', close);
  process.stdin.on('close', close);
  process.on('exit', () => {
    app.vault.clearCache();
    app.keys.stop();
  });
  await server.connect(transport);
}

main().catch((e) => {
  console.error(`[veil] fatal: ${e instanceof Error && e.name === 'UserError' ? e.message : 'startup failed'}`);
  process.exit(1);
});
