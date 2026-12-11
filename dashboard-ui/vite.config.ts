import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

const root = fileURLToPath(new URL('.', import.meta.url));

// Builds the Veil dashboard into ONE static index.html with the JS and CSS
// inlined (vite-plugin-singlefile). src/dashboard/page.ts reads that file at
// runtime and injects a fresh per-request CSP nonce into its <script>/<style>
// tags — it never ships with a nonce baked in, and nothing here references
// an external origin (no CDN fonts/scripts): that is what keeps the existing
// strict CSP (script-src/style-src 'nonce-...', no 'unsafe-inline') valid.
export default defineConfig({
  root,
  base: './',
  plugins: [react(), tailwindcss(), viteSingleFile()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsInlineLimit: 100000000,
    cssCodeSplit: false,
    modulePreload: false,
    target: 'es2020',
  },
});
