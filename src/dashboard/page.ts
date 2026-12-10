import { jsonForScript } from '../ui/server.js';

export interface DashboardPageData {
  nonce: string;
  csrf: string;
  version: string;
  revealSeconds: number;
  idleMs: number;
  lang?: 'es' | 'en';
}

/** Real brand mark (assets/logo-mark.svg), inlined so the header never needs a network request. */
const MARK = `<svg class="mark" viewBox="0 0 128 128" width="32" height="32" role="img" aria-label="Veil" focusable="false"><defs><linearGradient id="mL" x1="14" y1="22" x2="80" y2="112" gradientUnits="userSpaceOnUse"><stop stop-color="#2DD4BF"/><stop offset="1" stop-color="#22D3EE"/></linearGradient><linearGradient id="mR" x1="114" y1="22" x2="48" y2="112" gradientUnits="userSpaceOnUse"><stop stop-color="#6366F1"/><stop offset="1" stop-color="#22D3EE"/></linearGradient><linearGradient id="mD" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#2DD4BF"/><stop offset="1" stop-color="#22D3EE"/></linearGradient></defs><rect width="128" height="128" rx="28" fill="#0B1220"/><g transform="translate(64 64) scale(.82) translate(-64 -67)"><path d="M14 22H46L80 98L64 112Z" fill="url(#mL)" fill-opacity=".92"/><path d="M114 22H82L48 98L64 112Z" fill="url(#mR)" fill-opacity=".8"/><path d="M64 62L80 98L64 112L48 98Z" fill="#fff" fill-opacity=".22"/><circle cx="64" cy="32" r="6.5" fill="url(#mD)"/><path d="M61 38H67L69 52H59Z" fill="url(#mD)"/></g></svg>`;

/** A small hand-drawn icon set, referenced with <use> so icons never touch innerHTML with data. */
const ICONS = `<svg width="0" height="0" class="sprite" aria-hidden="true"><defs>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.6" y2="16.6"/></symbol>
<symbol id="i-plus" viewBox="0 0 24 24"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></symbol>
<symbol id="i-eye" viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></symbol>
<symbol id="i-eye-off" viewBox="0 0 24 24"><path d="M3 3l18 18"/><path d="M10.6 10.6a3 3 0 0 0 4.24 4.24"/><path d="M6.6 6.7C4 8.3 2 12 2 12s4 8 11 8c2 0 3.8-.5 5.3-1.3"/><path d="M19.4 8.4C20.9 9.8 22 12 22 12s-1 2-2.9 3.9"/></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 3v6h-6"/></symbol>
<symbol id="i-trash" viewBox="0 0 24 24"><path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></symbol>
<symbol id="i-check" viewBox="0 0 24 24"><path d="M20 6L9 17l-5-5"/></symbol>
<symbol id="i-x" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></symbol>
<symbol id="i-lock" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></symbol>
<symbol id="i-unlock" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.3-2.3"/></symbol>
<symbol id="i-server" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><circle cx="7" cy="7.5" r="1"/><circle cx="7" cy="16.5" r="1"/></symbol>
<symbol id="i-key" viewBox="0 0 24 24"><circle cx="7.5" cy="14.5" r="4.5"/><path d="M10.8 11.2 20 2"/><path d="M16 6l3 3"/><path d="M13 9l3 3"/></symbol>
<symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 3l8 3.5v5.3c0 5-3.4 8.3-8 9.7-4.6-1.4-8-4.7-8-9.7V6.5z"/></symbol>
<symbol id="i-clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></symbol>
<symbol id="i-terminal" viewBox="0 0 24 24"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M6 9l4 3-4 3"/><path d="M12 15h6"/></symbol>
<symbol id="i-chevron" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></symbol>
<symbol id="i-chevron-l" viewBox="0 0 24 24"><polyline points="15 6 9 12 15 18"/></symbol>
<symbol id="i-menu" viewBox="0 0 24 24"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/></symbol>
<symbol id="i-settings" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.6 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.6a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></symbol>
<symbol id="i-mail" viewBox="0 0 24 24"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m2 7 8.3 6a3 3 0 0 0 3.4 0L22 7"/></symbol>
<symbol id="i-user" viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.5-7 8-7s8 3 8 7"/></symbol>
<symbol id="i-link" viewBox="0 0 24 24"><path d="M9.5 14.5 14.5 9.5"/><path d="M11 6l1.3-1.3a4 4 0 0 1 5.7 5.7L16.7 11.7"/><path d="M13 18l-1.3 1.3a4 4 0 0 1-5.7-5.7L7.3 12.3"/></symbol>
</defs></svg>`;

const CSS = `
:root{color-scheme:dark light;--bg1:#07121a;--bg2:#0b2430;--bg3:#102a3a;--text:#e6f1f5;--muted:#8fa9b5;--card:rgba(255,255,255,.07);--card-b:rgba(255,255,255,.14);--card-hover:rgba(255,255,255,.11);--accent:#2dd4bf;--accent2:#22d3ee;--accent-ink:#04201d;--warn:#fbbf24;--bad:#f87171;--ok:#4ade80;--input:rgba(0,0,0,.28);--shadow:0 10px 40px rgba(0,0,0,.35);--r-lg:18px;--r-md:12px;--r-sm:8px;--side-w:228px;--side-w-c:68px}
@media (prefers-color-scheme: light){:root{--bg1:#eaf6f7;--bg2:#d9eef2;--bg3:#e6f3fb;--text:#0e2530;--muted:#4c6a77;--card:rgba(255,255,255,.62);--card-b:rgba(14,37,48,.14);--card-hover:rgba(255,255,255,.8);--accent:#0f9d8e;--accent2:#0891b2;--accent-ink:#fff;--warn:#b45309;--bad:#b91c1c;--ok:#15803d;--input:rgba(255,255,255,.75);--shadow:0 10px 36px rgba(20,60,80,.16)}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
body{margin:0;min-height:100vh;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--text);background:radial-gradient(1200px 700px at 12% -10%,var(--bg3),transparent 60%),radial-gradient(900px 600px at 105% 10%,rgba(34,211,238,.14),transparent 55%),linear-gradient(160deg,var(--bg1),var(--bg2));background-attachment:fixed}
a{color:var(--accent2)}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.88em}
:focus-visible{outline:2px solid var(--accent2);outline-offset:2px;border-radius:6px}
.ic{width:16px;height:16px;flex:0 0 auto;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;vertical-align:-3px}
.ic.lg{width:20px;height:20px}
.row-name{display:inline-flex;align-items:center;gap:8px}
.type-ic{width:26px;height:26px;border-radius:8px;background:var(--input);display:inline-flex;align-items:center;justify-content:center;color:var(--accent2);flex:0 0 auto}
.type-ic .ic{width:14px;height:14px}

/* ---------- app shell: sidebar + topbar + content ---------- */
.shell{display:flex;align-items:stretch;min-height:100vh}
.shell.no-chrome .sidebar,.shell.no-chrome #topbar{display:none}
.sidebar{width:var(--side-w);flex:0 0 var(--side-w);position:sticky;top:0;align-self:flex-start;height:100vh;display:flex;flex-direction:column;padding:14px 10px;border-right:1px solid var(--card-b);background:var(--card);-webkit-backdrop-filter:blur(18px) saturate(140%);backdrop-filter:blur(18px) saturate(140%);overflow-y:auto;z-index:6;transition:width .18s ease,flex-basis .18s ease}
.sidebar.collapsed{width:var(--side-w-c);flex-basis:var(--side-w-c)}
.side-brand{display:flex;align-items:center;gap:10px;padding:6px 8px 16px}
.side-brand strong{font-size:1.02rem}
.side-nav{display:flex;flex-direction:column;gap:2px;flex:1}
.side-link{display:flex;align-items:center;gap:12px;padding:10px 11px;border-radius:10px;color:var(--muted);font-size:.9rem;white-space:nowrap;overflow:hidden;width:100%;text-align:left;border:1px solid transparent;background:transparent}
.side-link .ic{flex:0 0 auto}
.side-link:hover{background:var(--input);color:var(--text)}
.side-link.active{background:linear-gradient(135deg,rgba(45,212,191,.16),rgba(34,211,238,.08));color:var(--text);border-color:var(--card-b)}
.side-link.active .ic{color:var(--accent2)}
.sidebar.collapsed .side-label,.sidebar.collapsed .side-brand strong,.sidebar.collapsed .side-brand small{display:none}
.sidebar.collapsed .side-link{justify-content:center}
.sidebar.collapsed .side-brand{justify-content:center}
.side-foot{margin-top:auto;padding-top:10px;border-top:1px solid var(--card-b)}
.side-collapse{display:flex;align-items:center;gap:10px;width:100%;justify-content:flex-start;color:var(--muted);background:transparent;border:1px solid transparent}
.sidebar.collapsed .side-collapse{justify-content:center}
.sidebar.collapsed .side-collapse .ic{transform:rotate(180deg)}
.main{flex:1;min-width:0;display:flex;flex-direction:column}
#topbar{position:sticky;top:0;z-index:5;background:var(--card);-webkit-backdrop-filter:blur(18px) saturate(140%);backdrop-filter:blur(18px) saturate(140%);border-bottom:1px solid var(--card-b)}
.topbar-in{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:12px 18px}
.topbar-in .sp{flex:1}
.wrap{max-width:1180px;margin:0 auto;padding:18px 18px 70px;width:100%}
.mobilebar{display:none;gap:4px;padding:6px;overflow-x:auto}
.navlink{display:inline-flex;align-items:center;gap:7px;white-space:nowrap;border:1px solid transparent;background:transparent;color:var(--muted);border-radius:999px;padding:7px 14px;font-size:.88rem}
.navlink:hover{color:var(--text);background:var(--input)}
.navlink.active{color:var(--text);background:var(--input);border-color:var(--card-b)}
@media (max-width:859px){
 .sidebar{display:none}
 .mobilebar{display:flex}
}
/* ---------- stats, cards ---------- */
.stats{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-bottom:18px}
.stat{display:flex;align-items:center;gap:12px;padding:14px 16px;cursor:pointer;border:1px solid var(--card-b);transition:background .15s,transform .1s}
.stat:hover{background:var(--card-hover)}
.stat:active{transform:translateY(1px)}
.stat-ic{width:34px;height:34px;border-radius:10px;background:var(--input);display:flex;align-items:center;justify-content:center;color:var(--accent2);flex:0 0 auto}
.stat-ic .ic{width:18px;height:18px}
.stat.bad .stat-ic{color:var(--bad)}.stat.warn .stat-ic{color:var(--warn)}
.stat-n{font-size:1.4rem;font-weight:700;line-height:1.1}
.stat-l{font-size:.78rem;color:var(--muted)}
section.sec{scroll-margin-top:18px;margin-bottom:18px}
.glass{background:var(--card);border:1px solid var(--card-b);border-radius:var(--r-lg);box-shadow:var(--shadow);-webkit-backdrop-filter:blur(18px) saturate(140%);backdrop-filter:blur(18px) saturate(140%)}
.card{padding:18px}
.card h2{margin:0;font-size:1.02rem;display:flex;align-items:center;gap:9px}
.card h2 .ic{color:var(--accent2)}
.sec-sub{margin:3px 0 0;color:var(--muted);font-size:.84rem;max-width:56ch}
.card-head{display:flex;align-items:flex-start;gap:10px;flex-wrap:wrap;margin-bottom:14px}
.card-head .chips,.card-head .btn,.card-head>button{margin-top:2px}
.card-head .sp{flex:1}
.pill{display:inline-flex;align-items:center;gap:6px;font-size:.78rem;padding:4px 11px;border-radius:999px;border:1px solid var(--card-b);background:var(--input);color:var(--muted)}
.pill .ic{width:13px;height:13px}
.pill.ok{color:var(--ok)}.pill.warn{color:var(--warn)}.pill.bad{color:var(--bad)}
button,.btn{font:inherit;cursor:pointer;border-radius:var(--r-sm);border:1px solid var(--card-b);background:var(--input);color:var(--text);padding:8px 14px;display:inline-flex;align-items:center;gap:7px}
button:hover{border-color:var(--accent2)}
button.primary{background:linear-gradient(135deg,var(--accent),var(--accent2));color:var(--accent-ink);border-color:transparent;font-weight:600}
button.danger{color:var(--bad)}
button.sm{padding:5px 11px;font-size:.84rem}
button:disabled{opacity:.5;cursor:not-allowed}
.ibtn{padding:7px;border-radius:9px}
.ibtn.danger:hover{border-color:var(--bad);color:var(--bad)}
.search-wrap{position:relative;flex:1 1 220px;min-width:180px}
.search-wrap .ic{position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--muted)}
.search-wrap input{padding-left:34px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{border-radius:999px;padding:6px 12px;font-size:.82rem;border:1px solid var(--card-b);background:transparent;color:var(--muted)}
.chip.active{background:var(--input);color:var(--text);border-color:var(--accent2)}
input,select{font:inherit;color:var(--text);background:var(--input);border:1px solid var(--card-b);border-radius:var(--r-sm);padding:8px 11px;width:100%}
label{display:block;font-size:.82rem;color:var(--muted);margin-bottom:3px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
.row>*{flex:1 1 150px}
.row>.fit{flex:0 0 auto}
table{width:100%;border-collapse:collapse}
th{font-size:.74rem;text-align:left;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.5px;position:sticky;top:0;background:transparent}
td,th{padding:10px 8px;border-bottom:1px solid var(--card-b);vertical-align:top}
tbody tr{transition:background .1s}
tbody tr:hover{background:var(--input)}
tr:last-child td{border-bottom:0}
.scroll{overflow-x:auto;max-height:560px;overflow-y:auto}
.muted{color:var(--muted)}
.actions{display:flex;gap:4px;flex-wrap:wrap}
.value{display:flex;gap:8px;align-items:center;margin-top:6px;padding:10px 12px;border-radius:var(--r-sm);background:var(--input);border:1px dashed var(--accent2)}
.value code{flex:1;word-break:break-all;user-select:all}
.bar{height:3px;border-radius:2px;background:var(--card-b);margin-top:8px;overflow:hidden}
.tag{font-size:.72rem;padding:2px 9px;border-radius:999px;background:var(--input);border:1px solid var(--card-b);margin:1px 3px 1px 0;display:inline-block}
.msg{margin:10px 0 0;font-size:.9rem;min-height:1.2em}
.msg.err{color:var(--bad)}.msg.ok{color:var(--ok)}
.help{margin-top:14px;padding:12px 14px;border-radius:var(--r-md);border:1px solid var(--card-b);background:var(--input);display:flex;gap:10px;align-items:flex-start}
.help .ic{margin-top:2px;color:var(--warn)}
.lock{max-width:460px;margin:8vh auto 0;padding:30px;text-align:center}
.lock .mark{margin:0 auto 14px}
.audit li{list-style:none;padding:8px 2px 8px 10px;border-left:2px solid var(--card-b);border-bottom:1px solid var(--card-b);font-size:.86rem;display:flex;gap:10px;flex-wrap:wrap;align-items:baseline}
.audit li.ev-add{border-left-color:var(--ok)}.audit li.ev-del{border-left-color:var(--bad)}.audit li.ev-unlock{border-left-color:var(--accent2)}.audit li.ev-reveal{border-left-color:var(--warn)}
.audit{margin:0;padding:0;max-height:360px;overflow:auto}
.audit .t{color:var(--muted);white-space:nowrap}
.audit .e{font-weight:600}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.copyrow{display:flex;gap:8px;align-items:center}
.copyrow code{flex:1;overflow-x:auto;white-space:nowrap;padding:7px 10px;border-radius:var(--r-sm);background:var(--input)}
.switch{display:inline-flex;align-items:center;cursor:pointer;position:relative}
.switch input{position:absolute;opacity:0;width:1px;height:1px}
.switch .track{width:40px;height:22px;border-radius:999px;background:var(--input);border:1px solid var(--card-b);display:inline-block;position:relative;transition:background .15s}
.switch .thumb{position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:var(--muted);transition:transform .15s,background .15s}
.switch input:checked+.track{background:linear-gradient(135deg,var(--accent),var(--accent2));border-color:transparent}
.switch input:checked+.track .thumb{transform:translateX(18px);background:#fff}
.switch input:focus-visible+.track{outline:2px solid var(--accent2);outline-offset:2px}
.switchrow{display:flex;align-items:center;gap:10px;margin:10px 0}
.cfg-row{display:flex;align-items:flex-start;gap:14px;padding:6px 0}
.cfg-ic{width:38px;height:38px;border-radius:10px;background:var(--input);display:flex;align-items:center;justify-content:center;color:var(--accent2);flex:0 0 auto}
.cfg-mid{flex:1;min-width:0}
.cfg-title{display:flex;align-items:center;flex-wrap:wrap}
.cfg-title .pill{margin-left:8px}
.cfg-line{margin:2px 0 6px}
.cfg-line2{margin:2px 0 0}
.cfg-sep{border:0;border-top:1px solid var(--card-b);margin:4px 0}
.center{text-align:center;margin-top:12px}
.h3{margin:4px 0 12px;font-size:.95rem}
.h3-sub{margin:16px 0 8px;font-size:.9rem;display:flex;align-items:center;gap:8px}
.skel-wrap{margin-top:20px}
.sprite{position:absolute;width:0;height:0}
.skeleton{margin:10px 0;height:14px;border-radius:6px;background:linear-gradient(90deg,var(--input),var(--card-hover),var(--input));background-size:200% 100%;animation:sk 1.3s ease-in-out infinite}
.skeleton.w1{width:70%}.skeleton.w2{width:50%}.skeleton.w3{width:85%}.skeleton.w4{width:60%}
@keyframes sk{0%{background-position:200% 0}100%{background-position:-200% 0}}
.fadein{animation:fade .25s ease}
@keyframes fade{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:none}}
.toasts{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:50;max-width:min(360px,calc(100vw - 32px))}
.toast{display:flex;align-items:center;gap:8px;padding:10px 14px;border-radius:var(--r-md);background:var(--surface,var(--bg2));border:1px solid var(--card-b);box-shadow:var(--shadow);opacity:0;transform:translateY(6px);transition:opacity .2s,transform .2s;color:var(--text);font-size:.88rem}
.toast.show{opacity:1;transform:none}
.toast.ok .ic{color:var(--ok)}.toast.err .ic{color:var(--bad)}
.foot{text-align:center;color:var(--muted);font-size:.8rem;margin-top:30px}
.bar-fill{height:100%;width:100%;background:linear-gradient(90deg,var(--accent),var(--accent2));transform-origin:left;animation:barshrink linear forwards;animation-duration:15s}
@keyframes barshrink{from{transform:scaleX(1)}to{transform:scaleX(0)}}
.bar-fill.d5{animation-duration:5s}.bar-fill.d10{animation-duration:10s}.bar-fill.d15{animation-duration:15s}.bar-fill.d20{animation-duration:20s}.bar-fill.d30{animation-duration:30s}.bar-fill.d45{animation-duration:45s}.bar-fill.d60{animation-duration:60s}.bar-fill.d90{animation-duration:90s}.bar-fill.d120{animation-duration:120s}
.modal-open{overflow:hidden}
.modal-backdrop{position:fixed;inset:0;background:rgba(3,10,16,.6);-webkit-backdrop-filter:blur(2px);backdrop-filter:blur(2px);display:flex;align-items:flex-start;justify-content:center;padding:6vh 16px;overflow-y:auto;z-index:40}
.modal{max-width:620px;width:100%;padding:22px}
.modal .card-head{margin-bottom:16px}
@media (max-width:560px){.card{padding:14px}.wrap{padding:14px 14px 60px}}
@media (max-width:760px){
 .scroll{overflow-x:visible;max-height:none}
 .scroll table,.scroll tbody,.scroll tr{display:block;width:100%}
 .scroll thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
 .scroll tr{border:1px solid var(--card-b);border-radius:var(--r-md);margin-bottom:10px;padding:4px 12px;background:var(--input)}
 .scroll td{display:flex;align-items:center;justify-content:space-between;gap:12px;border-bottom:1px solid var(--card-b);padding:9px 0}
 .scroll tr:last-child td:last-child{border-bottom:0}
 .scroll td[data-label]::before{content:attr(data-label);color:var(--muted);font-size:.72rem;text-transform:uppercase;letter-spacing:.4px;flex:0 0 auto}
 .scroll td .tag{margin:1px 0 1px 4px}
}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}.fadein{animation:none}.skeleton{animation:none}.sidebar{transition:none}}
@media (prefers-reduced-motion:no-preference){button{transition:border-color .15s,transform .05s}button:active{transform:translateY(1px)}}
`;

const JS = `
(function(){
'use strict';
var D = JSON.parse(document.getElementById('vd-data').textContent);
var T = {
 es:{title:'Veil',subtitle:'Panel',locked:'Bloqueado',unlocked:'Desbloqueado',via:'por',auto:'Modo auto',on:'activo',off:'apagado',until:'hasta',secrets:'Secretos',hostsStat:'Servidores',expiredStat:'Caducados',rotStat:'Por rotar',search:'Buscar por nombre, proyecto o etiqueta',name:'Nombre',dest:'Destino',project:'Proyecto',tags:'Etiquetas',status:'Estado',actions:'Acciones',reveal:'Mostrar valor',hide:'Ocultar valor',copy:'Copiar',copied:'Copiado al portapapeles',rotate:'Rotar',del:'Eliminar',confirmDel:'Esta acción no se puede deshacer.',expired:'caducado',rotDue:'rotar ya',ok:'vigente',none:'No hay secretos.',add:'Nuevo secreto',addShort:'Nuevo',rotateTitle:'Rotar secreto',value:'Valor (se escribe aquí, nunca se registra)',tagsHelp:'Etiquetas (separadas por coma)',rotDays:'Rotar cada (días)',save:'Guardar',saved:'Guardado',deleted:'Eliminado',hosts:'Servidores SSH y llaves',noHosts:'Sin servidores en ssh.hosts.',keys:'Llaves provisionadas',noKeys:'Sin llaves.',hint:'Comando ssh',host:'Servidor',alias:'Alias',fingerprint:'Huella',storage:'Guardado',autoCard:'Modo automático',autoDesc:'Permite al agente actuar sin pedirte aprobación en cada acción.',config:'Configuración',language:'Idioma',subSecrets:'Lo que pides al abrir el ojo solo lo ves tú, en una ventana aparte; el agente nunca recibe el valor.',subHosts:'Alias de ssh.hosts y llaves provisionadas con veil ssh_key_provision.',subAudit:'Registro con cadena de hashes a prueba de manipulación.',audit:'Auditoría (últimas 100)',chain:'Cadena íntegra',broken:'Cadena rota en la línea',unlockTitle:'Desbloquear Veil',unlockDesc:'Este equipo no pudo abrir el almacén solo. Escribe la contraseña maestra.',pw:'Contraseña maestra',unlock:'Desbloquear',forgot:'¿La olvidaste?',forgotText:'Ejecuta en tu terminal:',forgotNote:'Veil te guía para recuperar el acceso con tu frase o copia de respaldo. Sin ella, nadie puede recuperar los valores.',lock:'Bloquear',lang:'English',idle:'Sesión cerrada por inactividad. Ejecuta veil dashboard otra vez.',wrong:'No se pudo completar la acción',localOnly:'Solo local · 127.0.0.1 · tú, no el agente',revealNote:'se oculta en',agent:'agente',all:'Todos',showAll:'Mostrar todos',showLess:'Mostrar menos',loading:'Cargando…',tagline:'secretos que tu agente puede usar, nunca ver',cancel:'Cancelar',close:'Cerrar',collapse:'Contraer menú',expand:'Expandir menú',menu:'Menú',typeSsh:'Llave SSH',typePassword:'Contraseña',typeEmail:'Correo / usuario',typeUrl:'URL',typeToken:'Token / API key'},
 en:{title:'Veil',subtitle:'Dashboard',locked:'Locked',unlocked:'Unlocked',via:'via',auto:'Auto mode',on:'on',off:'off',until:'until',secrets:'Secrets',hostsStat:'Servers',expiredStat:'Expired',rotStat:'Rotation due',search:'Search by name, project or tag',name:'Name',dest:'Destination',project:'Project',tags:'Tags',status:'Status',actions:'Actions',reveal:'Reveal value',hide:'Hide value',copy:'Copy',copied:'Copied to clipboard',rotate:'Rotate',del:'Delete',confirmDel:'This cannot be undone.',expired:'expired',rotDue:'rotation due',ok:'valid',none:'No secrets yet.',add:'New secret',addShort:'New',rotateTitle:'Rotate secret',value:'Value (typed here, never logged)',tagsHelp:'Tags (comma separated)',rotDays:'Rotate every (days)',save:'Save',saved:'Saved',deleted:'Deleted',hosts:'SSH hosts & keys',noHosts:'No hosts in ssh.hosts.',keys:'Provisioned keys',noKeys:'No keys.',hint:'ssh command',host:'Server',alias:'Alias',fingerprint:'Fingerprint',storage:'Storage',autoCard:'Auto mode',autoDesc:'Lets the agent act without asking you to approve each action.',config:'Settings',language:'Language',subSecrets:'What you reveal with the eye icon opens in a separate window, visible only to you; the agent never receives the value.',subHosts:'Aliases from ssh.hosts and keys provisioned with veil ssh_key_provision.',subAudit:'Tamper-evident log with a hash chain.',audit:'Audit log (last 100)',chain:'Chain intact',broken:'Chain broken at line',unlockTitle:'Unlock Veil',unlockDesc:'This device could not open the vault by itself. Type the master password.',pw:'Master password',unlock:'Unlock',forgot:'Forgot it?',forgotText:'Run in your terminal:',forgotNote:'Veil walks you through regaining access with your recovery phrase or backup. Without it nobody can recover the stored values.',lock:'Lock',lang:'Español',idle:'Session closed after inactivity. Run veil dashboard again.',wrong:'The action could not be completed',localOnly:'Local only · 127.0.0.1 · you, not the agent',revealNote:'hides in',agent:'agent',all:'All',showAll:'Show all',showLess:'Show less',loading:'Loading…',tagline:'secrets your agent can use, never see',cancel:'Cancel',close:'Close',collapse:'Collapse menu',expand:'Expand menu',menu:'Menu',typeSsh:'SSH key',typePassword:'Password',typeEmail:'Email / user',typeUrl:'URL',typeToken:'Token / API key'}
};
var lang = (D.lang) || (function(){try{var s=localStorage.getItem('vd-lang');if(s==='es'||s==='en')return s;}catch(e){}return (navigator.language||'en').slice(0,2)==='es'?'es':'en';})();
function t(k){return T[lang][k]||k;}
function h(tag,attrs){var e=document.createElement(tag);if(attrs)for(var k in attrs){var v=attrs[k];if(v===null||v===undefined||v===false)continue;if(k==='class')e.className=v;else if(k==='text')e.textContent=v;else if(k.slice(0,2)==='on')e.addEventListener(k.slice(2),v);else e.setAttribute(k,v===true?'':v);}
 function put(c){if(c===null||c===undefined||c===false)return;if(Array.isArray(c)){for(var j=0;j<c.length;j++)put(c[j]);return;}e.appendChild(typeof c==='string'?document.createTextNode(c):c);}
 for(var i=2;i<arguments.length;i++)put(arguments[i]);return e;}
function icon(name,cls){var s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('class','ic'+(cls?(' '+cls):''));s.setAttribute('aria-hidden','true');var u=document.createElementNS('http://www.w3.org/2000/svg','use');u.setAttribute('href','#i-'+name);s.appendChild(u);return s;}
function iconBtn(name,label,onclick,cls){return h('button',{class:'ibtn'+(cls?' '+cls:''),type:'button','aria-label':label,title:label,onclick:onclick},icon(name));}
function markNode(){var svg=h('span',{'aria-hidden':'true'});svg.innerHTML=document.getElementById('vd-mark').innerHTML;return svg;}

/* ---------------------------------------------------------------- state */
var state=null, query='', filter='all', showAllRows=false, dead=false, toastBox=null;
var modal=null; // {kind:'add',secret?} | {kind:'reveal',secret,value,until,total,elId} | {kind:'delete',secret}
var revealTimeout=null, revealInterval=null;
var sections=[['sec-secrets','key','secrets'],['sec-hosts','server','hosts'],['sec-config','settings','config'],['sec-audit','clock','audit']];
var activeSection='sec-secrets';
var sideCollapsed=(function(){try{return localStorage.getItem('vd-side-c')==='1';}catch(e){return false;}})();
function durClass(ms){var sec=Math.round(ms/1000),steps=[5,10,15,20,30,45,60,90,120],best=steps[0];for(var i=0;i<steps.length;i++)if(Math.abs(steps[i]-sec)<Math.abs(best-sec))best=steps[i];return 'd'+best;}
async function api(path,body){
 var r=await fetch(path,{method:body?'POST':'GET',credentials:'same-origin',headers:body?{'Content-Type':'application/json','X-VD-CSRF':D.csrf}:{},body:body?JSON.stringify(body):undefined});
 if(r.status===403||r.status===421){dead=true;throw new Error('session');}
 return r.json();
}
async function load(){try{state=await api('/api/state');}catch(e){return ended();}render();}
function ended(){document.body.textContent='';var m=h('main',{class:'wrap'},h('div',{class:'glass lock',role:'alert'},icon('lock','lg'),h('p',{text:t('idle')})));document.body.appendChild(m);}
var idleAt=Date.now();
['click','keydown','pointermove'].forEach(function(ev){document.addEventListener(ev,function(){idleAt=Date.now();},{passive:true});});
setInterval(function(){if(!dead&&Date.now()-idleAt>D.idleMs){dead=true;ended();}},5000);
function toast(text,kind){
 if(!toastBox){toastBox=h('div',{class:'toasts','aria-live':'polite'});document.body.appendChild(toastBox);}
 var el=h('div',{class:'toast '+(kind||'ok')},icon(kind==='err'?'x':'check'),h('span',{text:text}));
 toastBox.appendChild(el);
 requestAnimationFrame(function(){el.classList.add('show');});
 setTimeout(function(){el.classList.remove('show');setTimeout(function(){el.remove();},250);},2600);
}
function copy(text){try{navigator.clipboard.writeText(text).then(function(){toast(t('copied'));},function(){});}catch(e){}}
function copyRow(cmd){return h('div',{class:'copyrow'},h('code',{text:cmd}),iconBtn('copy',t('copy'),function(){copy(cmd);}));}

/* ---------------------------------------------------------------- shell: sidebar + topbar */
function navTo(id){
 activeSection=id;
 var el=document.getElementById(id);
 if(el)el.scrollIntoView({behavior:'smooth',block:'start'});
 renderSidebar();
}
function toggleCollapse(){sideCollapsed=!sideCollapsed;try{localStorage.setItem('vd-side-c',sideCollapsed?'1':'0');}catch(e){}renderSidebar();}
function renderSidebar(){
 var side=document.getElementById('sidebar');
 side.textContent='';
 side.className='sidebar'+(sideCollapsed?' collapsed':'');
 var links=sections.map(function(sec){
  return h('button',{class:'side-link'+(activeSection===sec[0]?' active':''),type:'button',title:t(sec[2]),onclick:function(){navTo(sec[0]);}},icon(sec[1]),h('span',{class:'side-label',text:t(sec[2])}));
 });
 side.appendChild(h('div',{class:'side-brand'},markNode(),h('div',null,h('strong',{text:t('title')}),h('div',null,h('small',{class:'muted',text:t('subtitle')})))));
 side.appendChild(h('nav',{class:'side-nav','aria-label':'Sections'},links));
 side.appendChild(h('div',{class:'side-foot'},h('button',{class:'side-collapse',type:'button','aria-label':sideCollapsed?t('expand'):t('collapse'),onclick:toggleCollapse},icon('chevron-l'),h('span',{class:'side-label',text:t('collapse')}))));
}
function mobilebar(){
 return h('div',{class:'mobilebar'},sections.map(function(sec){
  return h('button',{class:'navlink'+(activeSection===sec[0]?' active':''),type:'button',onclick:function(){navTo(sec[0]);}},icon(sec[1]),h('span',{text:t(sec[2])}));
 }));
}
function renderTopbar(){
 var tb=document.getElementById('topbar');tb.textContent='';
 if(!state||state.locked)return;
 var v=state.vault||{},a=state.auto||{};
 var vp=h('span',{class:'pill '+(v.unlocked?'ok':'warn'),role:'status'},icon(v.unlocked?'unlock':'lock'),v.unlocked?(t('unlocked')+(v.via?' '+t('via')+' '+v.via:'')):t('locked'));
 var ap=h('span',{class:'pill '+(a.enabled?'warn':'')},icon('shield'),t('auto')+': '+(a.enabled?t('on'):t('off')));
 var lb=h('button',{class:'sm',type:'button','aria-label':'Language',onclick:function(){lang=lang==='es'?'en':'es';try{localStorage.setItem('vd-lang',lang);}catch(e){}renderAll();}},t('lang'));
 var lk=v.unlocked&&v.exists?h('button',{class:'sm',type:'button',onclick:async function(){await api('/api/lock',{});toast(t('lock'));load();}},icon('lock'),t('lock')):null;
 tb.appendChild(h('div',{class:'topbar-in'},h('span',{class:'pill',text:'v'+D.version}),vp,ap,h('span',{class:'sp'}),lk,lb));
 tb.appendChild(mobilebar());
}

/* ---------------------------------------------------------------- content pieces */
function statTiles(){
 var exp=state.secrets.filter(function(s){return s.expired;}).length;
 var rot=state.secrets.filter(function(s){return s.rotationDue;}).length;
 function tile(id,name,n,label,cls){return h('div',{class:'stat glass'+(cls&&n?(' '+cls):''),role:'button',tabindex:'0',onclick:function(){navTo(id);},onkeydown:function(e){if(e.key==='Enter')e.target.click();}},
   h('span',{class:'stat-ic'},icon(name)),h('div',null,h('div',{class:'stat-n',text:String(n)}),h('div',{class:'stat-l',text:label})));}
 return h('div',{class:'stats'},tile('sec-secrets','key',state.secrets.length,t('secrets')),tile('sec-secrets','clock',exp,t('expiredStat'),'bad'),tile('sec-secrets','refresh',rot,t('rotStat'),'warn'),tile('sec-hosts','server',state.hosts.length,t('hostsStat')));
}
function lockView(){
 var pw=h('input',{type:'password',id:'pw',autocomplete:'current-password','aria-describedby':'pwmsg'});
 var m=h('p',{class:'msg err',id:'pwmsg',role:'alert'});
 var form=h('form',null,h('label',{for:'pw',text:t('pw')}),pw,h('div',{class:'row'},h('button',{class:'primary fit',type:'submit'},icon('unlock'),t('unlock'))),m);
 form.addEventListener('submit',async function(ev){ev.preventDefault();m.textContent='';var r;try{r=await api('/api/unlock',{password:pw.value});}catch(e){return;}pw.value='';if(r.ok)load();else m.textContent=r.message||t('wrong');});
 return h('div',{class:'glass lock fadein'},markNode(),h('h2',{text:t('unlockTitle')}),h('p',{class:'muted',text:t('unlockDesc')}),form,
  h('div',{class:'help',role:'note'},icon('terminal','lg'),h('div',null,h('strong',{text:t('forgot')}),h('p',{text:t('forgotText')}),copyRow('veil recover'),h('p',{class:'muted',text:t('forgotNote')}))));
}
function badge(s){
 if(s.expired)return h('span',{class:'pill bad'},icon('clock'),t('expired'));
 if(s.rotationDue)return h('span',{class:'pill warn'},icon('refresh'),t('rotDue'));
 return h('span',{class:'pill ok'},icon('check'),t('ok'));
}
function key(s){return s.destination+':'+s.name;}
function typeOf(s){
 var n=s.name.toLowerCase(),tags=(s.tags||[]).join(' ').toLowerCase();
 if(n.indexOf('ssh_key.')===0||tags.indexOf('ssh-key')>=0||tags.indexOf('ssh')>=0)return['terminal','typeSsh'];
 if(/password|passwd|_pin$|_pwd$/.test(n)||tags.indexOf('password')>=0)return['lock','typePassword'];
 if(/_email$|_user$|email|username/.test(n)||tags.indexOf('email')>=0)return['mail','typeEmail'];
 if(/_url$|^url$/.test(n)||tags.indexOf('url')>=0)return['link','typeUrl'];
 return['key','typeToken'];
}

/* ---------------------------------------------------------------- modal plumbing */
function closeModal(){
 if(modal&&modal.kind==='reveal'){clearTimeout(revealTimeout);clearInterval(revealInterval);revealTimeout=null;revealInterval=null;}
 modal=null;renderModal();renderContent();
}
function openAdd(rotateOn){modal={kind:'add',secret:rotateOn||null};renderModal();}
function openDelete(s){modal={kind:'delete',secret:s};renderModal();}
async function doReveal(s){
 var k=key(s),r;try{r=await api('/api/reveal',{name:s.name,destination:s.destination});}catch(e){toast(t('wrong'),'err');return;}
 if(!r.ok){toast(r.message||t('wrong'),'err');return;}
 var idSafe='cd-'+k.replace(/[^A-Za-z0-9_-]/g,'_')+'-'+Date.now().toString(36);
 clearTimeout(revealTimeout);clearInterval(revealInterval);
 modal={kind:'reveal',secret:s,value:r.value,until:Date.now()+r.hideAfter*1000,total:r.hideAfter*1000,elId:idSafe};
 revealTimeout=setTimeout(closeModal,r.hideAfter*1000);
 revealInterval=setInterval(function(){
  var el=document.getElementById(idSafe);
  if(!el||!modal||modal.kind!=='reveal'){clearInterval(revealInterval);return;}
  var left=Math.max(0,modal.until-Date.now());
  el.textContent=t('revealNote')+' '+Math.round(left/1000)+' s';
 },1000);
 renderModal();renderContent();
}
function modalWrap(titleIcon,titleText,bodyNode){
 var closeBtn=iconBtn('x',t('close'),closeModal);
 var backdrop=h('div',{class:'modal-backdrop',onclick:function(e){if(e.target===backdrop)closeModal();}},
  h('div',{class:'modal glass fadein',role:'dialog','aria-modal':'true','aria-labelledby':'h-modal'},
   h('div',{class:'card-head'},h('h2',{id:'h-modal'},icon(titleIcon),titleText),h('span',{class:'sp'}),closeBtn),
   bodyNode));
 return backdrop;
}
function addModal(){
 var r=modal.secret;
 var name=h('input',{id:'vd-name',value:r?r.name:'',readonly:r?true:null,required:true,autocomplete:'off',pattern:'[A-Za-z_][A-Za-z0-9_.-]{0,127}'});
 var val=h('input',{id:'vd-val',type:'password',autocomplete:'new-password',required:true});
 var dest=h('select',{id:'vd-dest'},state.destinations.map(function(d){var o=h('option',{value:d,text:d});if((r?r.destination:state.defaultDestination)===d)o.setAttribute('selected','');return o;}));
 if(r)dest.disabled=true;
 var proj=h('input',{id:'vd-proj',value:r&&r.project?r.project:'',autocomplete:'off'});
 var tg=h('input',{id:'vd-tags',value:r?r.tags.join(', '):'',autocomplete:'off'});
 var rd=h('input',{id:'vd-rot',type:'number',min:'1',value:r&&r.rotateAfterDays?String(r.rotateAfterDays):''});
 var m=h('p',{class:'msg',role:'status'});
 var f=h('form',null,
  h('div',{class:'row'},h('div',null,h('label',{for:'vd-name',text:t('name')}),name),h('div',null,h('label',{for:'vd-dest',text:t('dest')}),dest)),
  h('div',{class:'row'},h('div',null,h('label',{for:'vd-val',text:t('value')}),val)),
  h('div',{class:'row'},h('div',null,h('label',{for:'vd-proj',text:t('project')}),proj),h('div',null,h('label',{for:'vd-tags',text:t('tagsHelp')}),tg),h('div',null,h('label',{for:'vd-rot',text:t('rotDays')}),rd)),
  h('div',{class:'row'},h('button',{class:'primary fit',type:'submit'},icon('check'),r?t('rotate'):t('save')),h('button',{class:'fit',type:'button',onclick:closeModal},t('cancel'))),m);
 f.addEventListener('submit',async function(ev){ev.preventDefault();m.className='msg';m.textContent='';
  var body={name:name.value.trim(),value:val.value,destination:dest.value,project:proj.value,tags:tg.value};if(rd.value)body.rotateAfterDays=Number(rd.value);
  var res;try{res=await api('/api/put',body);}catch(e){return;}val.value='';
  if(res.ok){toast(t('saved'));closeModal();await load();}else{m.className='msg err';m.textContent=res.message||t('wrong');}});
 return modalWrap(r?'refresh':'plus',r?t('rotateTitle')+': '+r.name:t('add'),f);
}
function revealModal(){
 var mo=modal,s=mo.secret,ty=typeOf(s);
 var left=Math.max(0,mo.until-Date.now());
 var body=h('div',null,
  h('p',{class:'muted',text:s.destination+' · '+(s.project||'—')}),
  h('div',{class:'value'},icon(ty[0]),h('code',{text:mo.value}),iconBtn('copy',t('copy'),function(){copy(mo.value);})),
  h('div',{class:'bar'},h('div',{class:'bar-fill '+durClass(mo.total)})),
  h('p',{class:'muted',id:mo.elId,text:t('revealNote')+' '+Math.round(left/1000)+' s'}),
  h('div',{class:'row'},h('button',{class:'fit',type:'button',onclick:closeModal},icon('eye-off'),t('hide'))));
 return modalWrap(ty[0],s.name,body);
}
function deleteModal(){
 var s=modal.secret;
 var body=h('div',null,
  h('p',null,h('strong',{text:s.name}),h('br'),h('span',{class:'muted',text:t('confirmDel')})),
  h('div',{class:'row'},
   h('button',{class:'danger fit',type:'button',onclick:async function(){try{await api('/api/delete',{name:s.name,destination:s.destination});}catch(e){return;}toast(t('deleted'));closeModal();load();}},icon('trash'),t('del')),
   h('button',{class:'fit',type:'button',onclick:closeModal},t('cancel'))));
 return modalWrap('trash',s.name,body);
}
function renderModal(){
 var mr=document.getElementById('modal-root');
 if(!mr)return;
 mr.textContent='';
 var open=Boolean(modal&&state&&!state.locked);
 document.documentElement.classList.toggle('modal-open',open);
 if(!open)return;
 var node=modal.kind==='add'?addModal():modal.kind==='reveal'?revealModal():deleteModal();
 mr.appendChild(node);
 if(modal.kind==='add'){var n=document.getElementById('vd-name');if(n&&!n.readOnly)n.focus();}
 else{var btn=mr.querySelector('.modal button');if(btn)btn.focus();}
}
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&modal)closeModal();});

/* ---------------------------------------------------------------- secrets / hosts / config / audit */
function secretsCard(){
 var q=query.toLowerCase();
 var all=state.secrets;
 var list=all.filter(function(s){
  if(filter==='expired'&&!s.expired)return false;
  if(filter==='rotdue'&&!s.rotationDue)return false;
  return !q||(s.name+' '+(s.project||'')+' '+s.tags.join(' ')+' '+s.destination).toLowerCase().indexOf(q)>=0;
 });
 var visible=showAllRows?list:list.slice(0,25);
 var search=h('div',{class:'search-wrap'},icon('search'),h('input',{type:'search',value:query,placeholder:t('search'),'aria-label':t('search'),oninput:function(e){query=e.target.value;var p=e.target.selectionStart;renderContent();var n=document.getElementById('vd-q');if(n){n.focus();n.setSelectionRange(p,p);}},id:'vd-q'}));
 var chips=h('div',{class:'chips'},
  h('button',{class:'chip'+(filter==='all'?' active':''),type:'button',text:t('all'),onclick:function(){filter='all';renderContent();}}),
  h('button',{class:'chip'+(filter==='expired'?' active':''),type:'button',text:t('expiredStat'),onclick:function(){filter='expired';renderContent();}}),
  h('button',{class:'chip'+(filter==='rotdue'?' active':''),type:'button',text:t('rotStat'),onclick:function(){filter='rotdue';renderContent();}}));
 var addBtn=h('button',{class:'primary sm',type:'button',onclick:function(){openAdd(null);}},icon('plus'),t('addShort'));
 var rows=visible.map(function(s){
  var k=key(s),ty=typeOf(s);
  var revealing=Boolean(modal&&modal.kind==='reveal'&&modal.secret===s);
  var act=h('div',{class:'actions'},
   iconBtn(revealing?'eye-off':'eye',(revealing?t('hide'):t('reveal'))+': '+s.name,function(){if(revealing)closeModal();else doReveal(s);}),
   iconBtn('refresh',t('rotate')+': '+s.name,function(){openAdd(s);}),
   iconBtn('trash',t('del')+': '+s.name,function(){openDelete(s);},'danger'));
  var nameCell=h('td',null,h('span',{class:'row-name',title:t(ty[1])},h('span',{class:'type-ic'},icon(ty[0])),h('strong',{class:'mono',text:s.name})));
  nameCell.setAttribute('data-label',t('name'));
  var destCell=h('td',{'data-label':t('dest'),text:s.destination});
  var projCell=h('td',{'data-label':t('project'),text:s.project||'—'});
  var tagsCell=h('td',{'data-label':t('tags')},s.tags.length?s.tags.map(function(x){return h('span',{class:'tag',text:x});}):'—');
  var statusCell=h('td',{'data-label':t('status')},badge(s));
  var actCell=h('td',{'data-label':t('actions')},act);
  return h('tr',null,nameCell,destCell,projCell,tagsCell,statusCell,actCell);
 });
 var table=visible.length?h('div',{class:'scroll'},h('table',null,h('thead',null,h('tr',null,['name','dest','project','tags','status','actions'].map(function(c){return h('th',{scope:'col',text:t(c)});}))),h('tbody',null,rows))):h('p',{class:'muted',text:t('none')});
 var more=list.length>25?h('div',{class:'center'},h('button',{class:'sm',type:'button',text:showAllRows?t('showLess'):t('showAll')+' ('+list.length+')',onclick:function(){showAllRows=!showAllRows;renderContent();}})):null;
 return h('section',{class:'card glass wide sec',id:'sec-secrets','aria-labelledby':'h-sec'},
  h('div',{class:'card-head'},h('div',null,h('h2',{id:'h-sec'},icon('key'),t('secrets')+' ('+all.length+')'),h('p',{class:'sec-sub',text:t('subSecrets')})),h('span',{class:'sp'}),chips,addBtn),
  search,table,more);
}
function sshCard(){
 var hosts=state.hosts.map(function(x){
  var cmd='ssh '+(x.port?'-p '+x.port+' ':'')+(x.user?x.user+'@':'')+x.host;
  return h('tr',null,h('td',{'data-label':t('host')},h('strong',{class:'mono',text:x.key})),h('td',{'data-label':t('hint')},copyRow(cmd)),h('td',{'data-label':t('alias'),class:'muted',text:x.keyAlias||'—'}));
 });
 var keys=state.keys.map(function(k){return h('tr',null,h('td',{'data-label':t('alias'),text:k.alias}),h('td',{'data-label':t('host'),class:'muted',text:k.host}),h('td',{'data-label':t('fingerprint')},h('code',{text:k.fingerprint})),h('td',{'data-label':t('storage'),class:'muted',text:k.storage}));});
 return h('section',{class:'card glass sec',id:'sec-hosts','aria-labelledby':'h-ssh'},
  h('h2',{id:'h-ssh'},icon('server'),t('hosts')),h('p',{class:'sec-sub',text:t('subHosts')}),
  hosts.length?h('div',{class:'scroll'},h('table',null,h('tbody',null,hosts))):h('p',{class:'muted',text:t('noHosts')}),
  h('h3',{class:'h3-sub'},icon('key'),t('keys')),
  keys.length?h('div',{class:'scroll'},h('table',null,h('tbody',null,keys))):h('p',{class:'muted',text:t('noKeys')}));
}
function autoRow(){
 var a=state.auto;
 var sw=h('input',{type:'checkbox',id:'vd-auto',class:'sr',checked:a.enabled?true:null});
 sw.addEventListener('change',async function(){var on=sw.checked;try{await api('/api/auto',{enabled:on});}catch(e){sw.checked=!on;return;}toast(on?t('on'):t('off'));load();});
 var toggle=h('label',{class:'switch',for:'vd-auto'},sw,h('span',{class:'track','aria-hidden':'true'},h('span',{class:'thumb'})));
 return h('div',{class:'cfg-row'},
  h('div',{class:'cfg-ic'},icon('shield')),
  h('div',{class:'cfg-mid'},h('div',{class:'cfg-title'},h('strong',{text:t('autoCard')}),h('span',{class:'pill '+(a.enabled?'warn':'')},a.enabled?t('on'):t('off'))),
   h('p',{class:'muted cfg-line',text:t('autoDesc')}),
   a.enabled&&a.until?h('p',{class:'muted cfg-line',text:t('until')+' '+a.until.slice(0,16).replace('T',' ')}):null,
   a.kinds&&a.kinds.length?h('div',{class:'chips'},a.kinds.map(function(kd){return h('span',{class:'tag',text:kd});})):null),
  toggle);
}
function langRow(){
 return h('div',{class:'cfg-row'},h('div',{class:'cfg-ic'},icon('settings')),
  h('div',{class:'cfg-mid'},h('div',{class:'cfg-title'},h('strong',{text:t('language')})),h('p',{class:'muted cfg-line2',text:lang==='es'?'Español':'English'})),
  h('button',{class:'sm',type:'button',onclick:function(){lang=lang==='es'?'en':'es';try{localStorage.setItem('vd-lang',lang);}catch(e){}renderAll();}},t('lang')));
}
function configCard(){
 return h('section',{class:'card glass sec',id:'sec-config','aria-labelledby':'h-cfg'},
  h('h2',{id:'h-cfg'},icon('settings'),t('config')),
  autoRow(),h('hr',{class:'cfg-sep'}),langRow());
}
function auditCard(){
 var A=state.audit,items=A.entries.map(function(e){
  var rest=[];for(var k in e){if(k!=='ts'&&k!=='event'&&k!=='agent'&&k!=='client')rest.push(k+'='+(typeof e[k]==='object'?JSON.stringify(e[k]):e[k]));}
  var ev=String(e.event||'');
  var cls=/delete/.test(ev)?'ev-del':/unlock|lock/.test(ev)?'ev-unlock':/reveal/.test(ev)?'ev-reveal':/put|created|updated|secret_write/.test(ev)?'ev-add':'';
  return h('li',{class:cls},h('span',{class:'t mono',text:(e.ts||'').replace('T',' ').slice(0,19)}),h('span',{class:'e',text:ev}),e.agent?h('span',{class:'muted',text:t('agent')+':'+e.agent}):null,h('span',{class:'muted mono',text:rest.join(' ')}));
 });
 return h('section',{class:'card glass wide sec',id:'sec-audit','aria-labelledby':'h-aud'},
  h('div',{class:'card-head'},h('div',null,h('h2',{id:'h-aud'},icon('clock'),t('audit')),h('p',{class:'sec-sub',text:t('subAudit')})),h('span',{class:'sp'}),A.broken?h('span',{class:'pill bad'},icon('x'),t('broken')+' '+A.broken):h('span',{class:'pill ok'},icon('check'),t('chain')+' · '+A.total)),
  h('ul',{class:'audit'},items));
}
function skeleton(){
 var rows=['w1','w2','w3','w4'].map(function(c){return h('div',{class:'skeleton '+c});});
 return h('div',{class:'glass card skel-wrap'},rows);
}

/* ---------------------------------------------------------------- top-level render */
var sectionObserver=null;
function setupSectionObserver(){
 if(sectionObserver)sectionObserver.disconnect();
 var els=sections.map(function(s){return document.getElementById(s[0]);}).filter(Boolean);
 if(!els.length||typeof IntersectionObserver==='undefined')return;
 sectionObserver=new IntersectionObserver(function(entries){
  entries.forEach(function(en){if(en.isIntersecting){activeSection=en.target.id;renderSidebar();}});
 },{rootMargin:'-15% 0px -70% 0px',threshold:0});
 els.forEach(function(el){sectionObserver.observe(el);});
}
function renderContent(){
 if(!state)return;
 var ae=document.activeElement&&document.activeElement.id;
 var root=document.getElementById('root');root.textContent='';
 var shell=document.querySelector('.shell');
 if(state.locked){
  shell.classList.add('no-chrome');
  root.appendChild(lockView());
 }else{
  shell.classList.remove('no-chrome');
  root.appendChild(statTiles());
  root.appendChild(secretsCard());
  root.appendChild(sshCard());
  root.appendChild(configCard());
  root.appendChild(auditCard());
  root.appendChild(h('p',{class:'foot',text:'Veil v'+D.version+' — '+t('tagline')}));
  setupSectionObserver();
 }
 if(ae&&document.getElementById(ae)&&ae!=='vd-q'){var el=document.getElementById(ae);if(el&&el.focus)el.focus();}
}
function renderAll(){
 if(dead)return;
 document.documentElement.lang=lang;document.title=t('subtitle')+' · '+t('title');
 if(!state){var root=document.getElementById('root');root.textContent='';root.appendChild(skeleton());renderTopbar();return;}
 renderTopbar();
 renderSidebar();
 renderContent();
 renderModal();
}
var render=renderAll;
setInterval(function(){if(!dead&&!modal&&document.visibilityState==='visible')load();},30000);
render();
load();
})();
`;

export function dashboardHtml(d: DashboardPageData): string {
  const lang = d.lang ?? 'en';
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<title>Veil</title>
<style nonce="${d.nonce}">${CSS}</style>
</head>
<body>
${ICONS}
<div class="shell">
<aside class="sidebar" id="sidebar" aria-label="Sections"></aside>
<div class="main">
<div id="topbar"></div>
<main class="wrap" id="root" aria-live="polite"></main>
</div>
</div>
<div id="modal-root"></div>
<noscript><p class="wrap">JavaScript is required for this local dashboard.</p></noscript>
<template id="vd-mark">${MARK}</template>
<script type="application/json" id="vd-data">${jsonForScript({ csrf: d.csrf, version: d.version, revealSeconds: d.revealSeconds, idleMs: d.idleMs, lang: d.lang })}</script>
<script nonce="${d.nonce}">${JS}</script>
</body>
</html>`;
}
