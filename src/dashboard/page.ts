import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { jsonForScript } from '../ui/server.js';

export interface DashboardPageData {
  nonce: string;
  csrf: string;
  version: string;
  revealSeconds: number;
  idleMs: number;
  lang?: 'es' | 'en';
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * The dashboard UI is a React app (dashboard-ui/) built by Vite into ONE static file
 * (vite-plugin-singlefile inlines its JS and CSS) and copied next to this compiled module as
 * `ui-bundle.html` by `scripts/copy-dashboard-ui.mjs` (see package.json "build"). It never ships
 * with a CSP nonce baked in — a fresh one is injected into its <script>/<style> tags on every
 * request here, and the per-install data (csrf token, version, …) replaces the empty `vd-data`
 * placeholder. Nothing in the bundle references an external origin (no CDN fonts/scripts), so
 * this keeps the server's strict CSP (script-src/style-src-elem 'nonce-...') valid; the only relaxation
 * is style-src-attr 'unsafe-inline', scoped to Radix's constant, non-data-driven inline style
 * attributes (see src/dashboard/server.ts and THREAT-MODEL.md §10) — no inline <style> or script.
 */
const TEMPLATE_PATH = path.join(__dirname, 'ui-bundle.html');
let template: string | undefined;

function loadTemplate(): string {
  if (template === undefined) template = readFileSync(TEMPLATE_PATH, 'utf8');
  return template;
}

const SCRIPT_OPEN = '<script type="module" crossorigin>';
const STYLE_OPEN = '<style rel="stylesheet" crossorigin>';
const DATA_PLACEHOLDER = '<script type="application/json" id="vd-data">{}</script>';

function replaceOnce(html: string, needle: string, replacement: string): string {
  const i = html.indexOf(needle);
  if (i < 0 || html.indexOf(needle, i + 1) >= 0) {
    throw new Error(`dashboard bundle: expected exactly one "${needle}" (vite-plugin-singlefile output shape changed?)`);
  }
  return html.slice(0, i) + replacement + html.slice(i + needle.length);
}

export function dashboardHtml(d: DashboardPageData): string {
  let html = loadTemplate();
  html = replaceOnce(html, SCRIPT_OPEN, `<script type="module" nonce="${d.nonce}">`);
  html = replaceOnce(html, STYLE_OPEN, `<style nonce="${d.nonce}">`);
  html = replaceOnce(
    html,
    DATA_PLACEHOLDER,
    `<script type="application/json" id="vd-data">${jsonForScript({ csrf: d.csrf, version: d.version, revealSeconds: d.revealSeconds, idleMs: d.idleMs, lang: d.lang })}</script>`,
  );
  return html;
}
