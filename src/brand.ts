/** Brand: inline mark, ANSI banner and tiny terminal helpers (no dependencies). */
import { VERSION } from './version.js';

/** Inline-safe mark (ids are prefixed so several copies can share one page). */
export const MARK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="32" height="32" role="img" aria-label="Veil"><defs><linearGradient id="vlL" x1="14" y1="22" x2="80" y2="112" gradientUnits="userSpaceOnUse"><stop stop-color="#2DD4BF"/><stop offset="1" stop-color="#22D3EE"/></linearGradient><linearGradient id="vlR" x1="114" y1="22" x2="48" y2="112" gradientUnits="userSpaceOnUse"><stop stop-color="#6366F1"/><stop offset="1" stop-color="#22D3EE"/></linearGradient></defs><rect width="128" height="128" rx="28" fill="#0B1220"/><g transform="translate(64 64) scale(.82) translate(-64 -67)"><path d="M14 22H46L80 98L64 112Z" fill="url(#vlL)" fill-opacity=".92"/><path d="M114 22H82L48 98L64 112Z" fill="url(#vlR)" fill-opacity=".8"/><path d="M64 62L80 98L64 112L48 98Z" fill="#fff" fill-opacity=".22"/><circle cx="64" cy="32" r="6.5" fill="#2DD4BF"/><path d="M61 38H67L69 52H59Z" fill="#2DD4BF"/></g></svg>`;

type Stream = { isTTY?: boolean };

/** Colour is on for a TTY unless NO_COLOR / TERM=dumb; FORCE_COLOR overrides both ways. */
export function colorEnabled(stream: Stream = process.stdout, env: NodeJS.ProcessEnv = process.env): boolean {
  const f = env.FORCE_COLOR;
  if (f !== undefined && f !== '') return f !== '0' && f !== 'false';
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  if (env.TERM === 'dumb') return false;
  return Boolean(stream.isTTY);
}

/** Unicode glyphs unless the terminal is likely to mangle them (legacy Windows consoles, dumb TERM, VEIL_ASCII). */
export function unicodeEnabled(env: NodeJS.ProcessEnv = process.env, platform: string = process.platform): boolean {
  if (env.VEIL_ASCII) return false;
  if (env.TERM === 'dumb' || env.TERM === 'linux') return false;
  if (platform === 'win32') return Boolean(env.WT_SESSION || env.TERM_PROGRAM || env.ConEmuANSI === 'ON' || env.TERM?.includes('xterm'));
  return true;
}

const wrap = (open: string, close = '0') => (s: string, on = colorEnabled()): string => (on ? `\x1b[${open}m${s}\x1b[${close}m` : s);
export const paint = {
  bold: wrap('1', '22'),
  dim: wrap('2', '22'),
  red: wrap('31', '39'),
  green: wrap('32', '39'),
  yellow: wrap('33', '39'),
  cyan: wrap('36', '39'),
  teal: (s: string, on = colorEnabled()) => (on ? `\x1b[38;2;45;212;191m${s}\x1b[39m` : s),
  indigo: (s: string, on = colorEnabled()) => (on ? `\x1b[38;2;99;102;241m${s}\x1b[39m` : s),
  rgb: (r: number, g: number, b: number, s: string, on = colorEnabled()) => (on ? `\x1b[38;2;${r};${g};${b}m${s}\x1b[39m` : s),
};

const lerp = (a: number[], b: number[], t: number) => a.map((v, i) => Math.round(v + (b[i]! - v) * t));
const STOPS = [[45, 212, 191], [34, 211, 238], [99, 102, 241]];
/** Teal -> cyan -> indigo at t in [0,1]. */
export function gradientAt(t: number): [number, number, number] {
  const x = Math.min(1, Math.max(0, t)) * 2;
  const i = Math.min(1, Math.floor(x));
  const c = lerp(STOPS[i]!, STOPS[i + 1]!, x - i);
  return [c[0]!, c[1]!, c[2]!];
}

const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '');
const width = (s: string) => [...strip(s)].length;

export function glyphs(unicode = unicodeEnabled()) {
  return unicode
    ? { ok: '✔', warn: '▲', fail: '✘', dot: '•', arrow: '→', h: '─', v: '│', tl: '╭', tr: '╮', bl: '╰', br: '╯' }
    : { ok: '+', warn: '!', fail: 'x', dot: '*', arrow: '->', h: '-', v: '|', tl: '+', tr: '+', bl: '+', br: '+' };
}

export const ok = (s: string, on = colorEnabled()): string => `${paint.green(glyphs().ok, on)} ${s}`;
export const warn = (s: string, on = colorEnabled()): string => `${paint.yellow(glyphs().warn, on)} ${s}`;
export const fail = (s: string, on = colorEnabled()): string => `${paint.red(glyphs().fail, on)} ${s}`;

/** Rounded box around lines. */
export function box(lines: string[] | string, title?: string): string {
  const g = glyphs();
  const body = Array.isArray(lines) ? lines : lines.split('\n');
  const inner = Math.max(width(title ?? '') + 2, ...body.map(width));
  const head = title ? `${g.h} ${title} ${g.h.repeat(Math.max(0, inner - width(title) - 1))}` : g.h.repeat(inner + 2);
  return [`${g.tl}${head}${g.tr}`, ...body.map((l) => `${g.v} ${l}${' '.repeat(inner - width(l))} ${g.v}`), `${g.bl}${g.h.repeat(inner + 2)}${g.br}`].join('\n');
}

/** Two-or-more column aligned table (cells may contain ANSI). */
export function table(rows: string[][], gap = 2): string {
  const cols = Math.max(0, ...rows.map((r) => r.length));
  const w = Array.from({ length: cols }, (_, c) => Math.max(...rows.map((r) => width(r[c] ?? ''))));
  return rows.map((r) => r.map((cell, c) => (c === r.length - 1 ? cell : cell + ' '.repeat(w[c]! - width(cell) + gap))).join('').trimEnd()).join('\n');
}

const MARK_ROWS = ['██▙ ● ▟██', ' ▜█▙ ▟█▛ ', '  ▜█▙█▛  ', '   ▜█▛   ', '    ▀    '];
const MARK_ASCII = ['\\    //', ' \\  // ', '  \\// ', '   \/  ', '        '];

/** Compact brand banner: gradient mark + "veil <version>" + tagline. */
export function bannerAscii(color: boolean = colorEnabled()): string {
  const uni = unicodeEnabled();
  const rows = uni ? MARK_ROWS : MARK_ASCII;
  const n = Math.max(...rows.map((r) => r.length));
  const paintRow = (r: string) => [...r].map((ch, i) => (ch === ' ' ? ch : paint.rgb(...gradientAt(i / (n - 1)), ch, color))).join('');
  const side = ['', '', `${paint.bold('veil', color)} ${paint.dim(VERSION, color)}`, paint.dim('secrets your agent can use, never see', color), ''];
  return rows.map((r, i) => `  ${paintRow(r)}${' '.repeat(n - r.length)}   ${side[i] ?? ''}`.trimEnd()).join('\n');
}
