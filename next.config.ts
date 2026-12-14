import type { NextConfig } from 'next';

/**
 * Extra origins allowed to frame the app (e.g. sandbox previews).
 * Set FRAME_ANCESTORS="https://*.preview.example" in the environment to extend.
 */
const extraFrameAncestors = (process.env.FRAME_ANCESTORS ?? '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const frameAncestors = ["'self'", 'https://*.e2b.app', ...extraFrameAncestors].join(' ');

const securityHeaders = [
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  // SAMEORIGIN (not DENY) so the app can be embedded in trusted preview panes;
  // combined with CSP frame-ancestors below for the full allow-list.
  { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=(), payment=()' },
  { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' },
  { key: 'X-DNS-Prefetch-Control', value: 'off' },
  {
    key: 'Content-Security-Policy',
    value: [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: blob:",
      "font-src 'self' data:",
      "connect-src 'self'",
      `frame-ancestors ${frameAncestors}`,
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; '),
  },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  async headers() {
    return [{ source: '/(.*)', headers: securityHeaders }];
  },
};

export default nextConfig;
