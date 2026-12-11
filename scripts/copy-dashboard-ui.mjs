#!/usr/bin/env node
// Copies the Vite-built single-file dashboard (dashboard-ui/dist/index.html) to TWO places:
//  - dist/dashboard/ui-bundle.html, next to the *compiled* src/dashboard/page.js (what the
//    published package and `node dist/cli.js` read).
//  - src/dashboard/ui-bundle.html, next to the *source* page.ts (what vitest reads when it runs
//    TypeScript source directly, e.g. `pnpm test`). Gitignored: it's a generated build artifact.
// Run after `vite build` and before `tsc` (see package.json "build"); both page.ts load paths are
// relative to their own location via import.meta.url, so this must happen before anything needs
// to read the dashboard.
import { copyFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const builtHtml = path.join(root, 'dashboard-ui', 'dist', 'index.html');

if (!existsSync(builtHtml)) {
  console.error(`[copy-dashboard-ui] ${builtHtml} not found; run "vite build --config dashboard-ui/vite.config.ts" first`);
  process.exit(1);
}
for (const outDir of [path.join(root, 'dist', 'dashboard'), path.join(root, 'src', 'dashboard')]) {
  mkdirSync(outDir, { recursive: true });
  const dest = path.join(outDir, 'ui-bundle.html');
  copyFileSync(builtHtml, dest);
  console.log(`[copy-dashboard-ui] ${dest}`);
}
