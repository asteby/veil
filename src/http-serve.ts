/**
 * `veil serve --http`: the same MCP server over Streamable HTTP for clients that cannot launch
 * a stdio process. Bound to 127.0.0.1 ONLY, Bearer token required (256-bit, generated once,
 * stored 0600, shown only on the person's terminal), Host/Origin checks against DNS rebinding,
 * no CORS headers. Veil never opens a tunnel.
 */
import { randomUUID } from 'node:crypto';
import { chmodSync, existsSync, readFileSync } from 'node:fs';
import { createServer as createHttp, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { App } from './app.js';
import { LocalFileIO } from './fileio.js';
import { createServer } from './server.js';
import { expandHome, randomToken, safeEqual, UserError } from './util.js';

export const HTTP_HELP = `  serve --http [--port 8787] [--token-file FILE]
                                               MCP over HTTP on 127.0.0.1 only, Authorization: Bearer <token>
                                               (token created once in <veil home>/http-token, 0600, printed
                                               only to this terminal; endpoint: http://127.0.0.1:PORT/mcp)
                                               ChatGPT (and any remote client) cannot reach 127.0.0.1: YOU must
                                               start a tunnel yourself (Veil never opens one) and keep the token
                                               secret; anyone with token + URL can use your unlocked vault tools
                                               (each new action still needs your approval on the local page).`;

export interface HttpServeOpts {
  port?: number; // default 8787; 0 = random free port
  tokenFile?: string;
  /** print the token and URL to the terminal (default true when stderr is a TTY) */
  announce?: boolean;
  /** extra Host names accepted, e.g. a tunnel hostname the person chose */
  allowedHosts?: string[];
}

export interface HttpHandle {
  port: number;
  url: string;
  tokenFile: string;
  close(): Promise<void>;
  closed: Promise<void>;
}

const MAX_BODY = 4 * 1024 * 1024;

/** Reads (or creates once, 0600) the HTTP token. */
export async function loadOrCreateToken(file: string): Promise<{ token: string; created: boolean }> {
  if (existsSync(file)) {
    const t = readFileSync(file, 'utf8').trim();
    if (t.length >= 32) {
      try {
        chmodSync(file, 0o600);
      } catch {
        /* windows */
      }
      return { token: t, created: false };
    }
  }
  const token = randomToken(32);
  await new LocalFileIO().writeAtomic(file, token + '\n', { mode: '0600' });
  return { token, created: true };
}

function reply(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  if (res.headersSent) return;
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let n = 0;
  for await (const c of req) {
    n += (c as Buffer).length;
    if (n > MAX_BODY) throw new UserError('body too large', 'too_large');
    chunks.push(c as Buffer);
  }
  if (!n) return undefined;
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export async function runHttpServe(app: App, opts: HttpServeOpts = {}): Promise<HttpHandle> {
  const tokenFile = expandHome(opts.tokenFile ?? path.join(app.paths.home, 'http-token'));
  const { token, created } = await loadOrCreateToken(tokenFile);
  const sessions = new Map<string, { transport: StreamableHTTPServerTransport; server: McpServer }>();
  let port = opts.port ?? 8787;
  const extraHosts = new Set((opts.allowedHosts ?? []).map((h) => h.toLowerCase()));

  const hostOk = (h: string | undefined) => {
    if (!h) return false;
    const v = h.toLowerCase();
    return [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`].includes(v) || extraHosts.has(v);
  };
  const originOk = (o: string | undefined) => {
    if (!o) return true; // non-browser clients send none
    try {
      const u = new URL(o);
      return hostOk(u.host);
    } catch {
      return false;
    }
  };

  const http: Server = createHttp((req, res) => {
    void (async () => {
      try {
        if (!hostOk(req.headers.host)) return reply(res, 421, { error: 'misdirected: unexpected Host' });
        if (!originOk(req.headers.origin)) return reply(res, 403, { error: 'forbidden origin' });
        const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization ?? '');
        if (!m || !safeEqual(m[1]!.trim(), token)) return reply(res, 401, { error: 'unauthorized' }, { 'www-authenticate': 'Bearer' });
        if (new URL(req.url ?? '/', 'http://x').pathname !== '/mcp') return reply(res, 404, { error: 'not found; use /mcp' });
        const sid = req.headers['mcp-session-id'];
        const id = Array.isArray(sid) ? sid[0] : sid;
        let body: unknown;
        if (req.method === 'POST') {
          try {
            body = await readBody(req);
          } catch (e) {
            return reply(res, e instanceof UserError ? 413 : 400, { error: e instanceof UserError ? 'body too large' : 'invalid JSON' });
          }
        }
        let s = id ? sessions.get(id) : undefined;
        if (!s) {
          const isInit = req.method === 'POST' && (Array.isArray(body) ? body : [body]).some((b) => (b as { method?: string } | undefined)?.method === 'initialize');
          if (id || !isInit) return reply(res, id ? 404 : 400, { error: id ? 'unknown session' : 'missing session; send initialize first' });
          const server = createServer(app);
          const transport = new StreamableHTTPServerTransport({
            sessionIdGenerator: () => randomUUID(),
            onsessioninitialized: (sessionId) => {
              sessions.set(sessionId, { transport, server });
            },
          });
          transport.onclose = () => {
            if (transport.sessionId) sessions.delete(transport.sessionId);
          };
          await server.connect(transport);
          s = { transport, server };
        }
        await s.transport.handleRequest(req, res, body);
      } catch {
        reply(res, 500, { error: 'internal error' });
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    http.once('error', reject);
    http.listen(port, '127.0.0.1', () => resolve());
  });
  port = (http.address() as AddressInfo).port;
  const url = `http://127.0.0.1:${port}/mcp`;

  let resolveClosed!: () => void;
  const closed = new Promise<void>((r) => (resolveClosed = r));
  const close = async () => {
    for (const s of sessions.values()) await s.server.close().catch(() => undefined);
    sessions.clear();
    await new Promise<void>((r) => {
      http.close(() => r());
      http.closeAllConnections?.();
    });
    resolveClosed();
  };

  if (opts.announce ?? process.stderr.isTTY) {
    process.stderr.write(`veil MCP over HTTP: ${url}\n`);
    process.stderr.write(`token file: ${tokenFile}${created ? ' (created now)' : ''}\n`);
    process.stderr.write(`Authorization: Bearer ${token}\n`);
    process.stderr.write('Listening on 127.0.0.1 only. ChatGPT cannot reach this without a tunnel YOU start (Veil never opens one).\n');
  }
  return { port, url, tokenFile, close, closed };
}
