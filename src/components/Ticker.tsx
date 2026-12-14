const SIGNALS = [
  'Expired certificate',
  'Domain registered 4 days ago',
  'Listed on Spamhaus DBL',
  'Flagged by Google Safe Browsing',
  'Seed phrase request form',
  'Credentials posted off-domain',
  '“Guaranteed 25% daily profit”',
  'No refund policy on a store',
  'Wallet address in CryptoScamDB',
  'HTTP does not redirect to HTTPS',
  'Never archived by the Wayback Machine',
  'Self-signed certificate',
  'Form asks for SSN on non-gov domain',
  'URL shortener hiding destination',
  'Typosquat of a major brand',
  'Gift-card payment demand',
];

/**
 * Pure-CSS infinite marquee. Content is duplicated once so the loop is seamless;
 * pauses on hover and is disabled entirely under prefers-reduced-motion (CSS).
 */
export function Ticker() {
  return (
    <div
      className="relative flex overflow-hidden border-y border-ink-600/40 bg-ink-900/40 py-3"
      aria-label="Examples of scam signals Verdikt detects"
    >
      <div className="pointer-events-none absolute inset-y-0 left-0 z-10 w-24 bg-gradient-to-r from-ink-950 to-transparent" />
      <div className="pointer-events-none absolute inset-y-0 right-0 z-10 w-24 bg-gradient-to-l from-ink-950 to-transparent" />
      <div className="flex min-w-max animate-marquee items-center gap-3">
        {[...SIGNALS, ...SIGNALS].map((s, i) => (
          <span
            key={`${s}-${i}`}
            className="inline-flex items-center gap-2 whitespace-nowrap rounded-full border border-ink-600/50 bg-ink-850/70 px-3 py-1 font-mono text-[11px] text-mist-300"
          >
            <span className="h-1.5 w-1.5 rounded-full bg-danger-400/80" />
            {s}
          </span>
        ))}
      </div>
    </div>
  );
}
