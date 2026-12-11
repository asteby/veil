import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { setNonce } from 'get-nonce';
import App from './App';
import './styles.css';

// The server gives this page's own <script> a per-request CSP nonce (style-src-elem is
// nonce-only, no 'unsafe-inline'). Radix's scroll lock (react-remove-scroll-bar, via
// react-style-singleton) injects one <style> tag at runtime; reuse this script's nonce so
// that tag is valid instead of silently dropped. Read the live IDL property, never the
// attribute (browsers always return '' for getAttribute('nonce')).
const ownNonce = (document.currentScript as HTMLScriptElement | null)?.nonce || document.querySelector<HTMLScriptElement>('script[nonce]')?.nonce;
if (ownNonce) setNonce(ownNonce);

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
