/**
 * `veil dashboard`: local dashboard for the person (127.0.0.1, per-run token printed only here).
 * The agent has no tool that reaches it.
 */
import { spawn } from 'node:child_process';
import type { App } from './app.js';
import { DashboardServer } from './dashboard/server.js';

export const DASHBOARD_HELP = `veil dashboard — local dashboard (secrets, SSH, auto mode, audit)

  veil dashboard [--no-open] [--port N]

Starts a server on 127.0.0.1 and opens your browser. Opens without a password when this
device can unlock the vault; otherwise it asks for the master password on the page
(forgot it? "veil recover"). The link is private to this terminal: do not share it.
The session ends after 30 minutes without activity, or with Ctrl+C.`;

/** Opens a URL in the default browser (Windows: cmd /c start, macOS: open, else xdg-open). */
export function openBrowser(url: string): Promise<boolean> {
  const cmd = process.platform === 'win32' ? ['cmd', '/c', 'start', '', url] : process.platform === 'darwin' ? ['open', url] : ['xdg-open', url];
  return new Promise((resolve) => {
    try {
      const child = spawn(cmd[0]!, cmd.slice(1), { stdio: 'ignore', detached: true, windowsHide: true });
      child.on('error', () => resolve(false));
      child.on('spawn', () => {
        child.unref();
        resolve(true);
      });
    } catch {
      resolve(false);
    }
  });
}

export async function runDashboardCli(argv: string[], makeApp: () => App): Promise<number | undefined> {
  if (argv[0] !== 'dashboard') return undefined;
  const args = argv.slice(1);
  if (args.includes('--help') || args.includes('-h') || args[0] === 'help') {
    process.stdout.write(`${DASHBOARD_HELP}\n`);
    return 0;
  }
  let port = 0;
  let open = true;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--no-open') open = false;
    else if (a === '--port' || a.startsWith('--port=')) {
      const raw = a.includes('=') ? a.split('=')[1] : args[++i];
      port = Number(raw);
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        process.stderr.write('--port needs a number between 0 and 65535\n');
        return 2;
      }
    } else {
      process.stderr.write(`unknown option ${a}\n${DASHBOARD_HELP}\n`);
      return 2;
    }
  }
  const app = makeApp();
  let finish: () => void = () => undefined;
  const done = new Promise<void>((r) => (finish = r));
  const server = new DashboardServer(app, { port, onIdle: finish });
  let url: string;
  try {
    url = await server.start();
  } catch (e) {
    process.stderr.write(`could not start the dashboard: ${e instanceof Error ? e.message : String(e)}\n`);
    await app.shutdown().catch(() => undefined);
    return 1;
  }
  process.stdout.write(`Veil dashboard: ${url}\nPrivate link for this terminal only (single browser). Ctrl+C to stop; idle sessions end after 30 minutes.\n`);
  if (open && !(await openBrowser(url))) process.stderr.write('could not open the browser; open the link above yourself.\n');
  const onSig = () => finish();
  process.once('SIGINT', onSig);
  process.once('SIGTERM', onSig);
  await done;
  process.stdout.write('Dashboard closed.\n');
  await server.stop();
  await app.shutdown().catch(() => undefined);
  return 0;
}
