/** The real brand mark (assets/logo-mark.svg) as a React component — no innerHTML, no network request. */
export function Mark({ size = 32 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 128 128" role="img" aria-label="Veil" focusable="false">
      <defs>
        <linearGradient id="mL" x1="14" y1="22" x2="80" y2="112" gradientUnits="userSpaceOnUse">
          <stop stopColor="#2DD4BF" />
          <stop offset="1" stopColor="#22D3EE" />
        </linearGradient>
        <linearGradient id="mR" x1="114" y1="22" x2="48" y2="112" gradientUnits="userSpaceOnUse">
          <stop stopColor="#6366F1" />
          <stop offset="1" stopColor="#22D3EE" />
        </linearGradient>
        <linearGradient id="mD" x1="0" y1="0" x2="1" y2="1">
          <stop stopColor="#2DD4BF" />
          <stop offset="1" stopColor="#22D3EE" />
        </linearGradient>
      </defs>
      <rect width="128" height="128" rx="28" fill="#0B1220" />
      <g transform="translate(64 64) scale(.82) translate(-64 -67)">
        <path d="M14 22H46L80 98L64 112Z" fill="url(#mL)" fillOpacity=".92" />
        <path d="M114 22H82L48 98L64 112Z" fill="url(#mR)" fillOpacity=".8" />
        <path d="M64 62L80 98L64 112L48 98Z" fill="#fff" fillOpacity=".22" />
        <circle cx="64" cy="32" r="6.5" fill="url(#mD)" />
        <path d="M61 38H67L69 52H59Z" fill="url(#mD)" />
      </g>
    </svg>
  );
}
