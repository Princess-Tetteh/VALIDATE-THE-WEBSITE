import type { Category, CheckStatus, Severity, Verdict } from '@/lib/types';

export const CATEGORY_META: Record<Category, { label: string; short: string; blurb: string }> = {
  transport: { label: 'Transport & TLS', short: 'TLS', blurb: 'Certificates, HTTPS and redirects' },
  domain: {
    label: 'Domain & Registration',
    short: 'Domain',
    blurb: 'Age, brand, TLD, DNS and mail auth',
  },
  reputation: {
    label: 'Reputation',
    short: 'Reputation',
    blurb: 'Blocklists, phishing feeds, vendor detections',
  },
  content: {
    label: 'Page Content & Claims',
    short: 'Content',
    blurb: 'Scam language, forms, quality, contacts',
  },
  infrastructure: {
    label: 'Infrastructure & Headers',
    short: 'Infra',
    blurb: 'Security headers, hosting, mixed content',
  },
  commerce: {
    label: 'Commerce & Payments',
    short: 'Commerce',
    blurb: 'Payment rails, refund policies, wallets',
  },
};

export const BAND_STYLES: Record<
  Verdict['band'],
  { text: string; bg: string; ring: string; dot: string; hex: string }
> = {
  safe: {
    text: 'text-signal-500',
    bg: 'bg-signal-500/10',
    ring: 'ring-signal-500/30',
    dot: 'bg-signal-500',
    hex: '#34d399',
  },
  caution: {
    text: 'text-lime-400',
    bg: 'bg-lime-400/10',
    ring: 'ring-lime-400/30',
    dot: 'bg-lime-400',
    hex: '#a3e635',
  },
  suspicious: {
    text: 'text-amber-400',
    bg: 'bg-amber-400/10',
    ring: 'ring-amber-400/30',
    dot: 'bg-amber-400',
    hex: '#fbbf24',
  },
  danger: {
    text: 'text-danger-400',
    bg: 'bg-danger-400/10',
    ring: 'ring-danger-400/30',
    dot: 'bg-danger-400',
    hex: '#f87171',
  },
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

export const SEVERITY_STYLE: Record<Severity, string> = {
  critical: 'bg-danger-500/15 text-danger-400 border-danger-500/30',
  high: 'bg-danger-400/10 text-orange-400 border-orange-400/30',
  medium: 'bg-amber-400/10 text-amber-400 border-amber-400/30',
  low: 'bg-ink-600/40 text-mist-300 border-ink-500/40',
  info: 'bg-signal-500/10 text-signal-400 border-signal-500/25',
};

export const STATUS_STYLE: Record<CheckStatus, string> = {
  ok: 'bg-signal-500/10 text-signal-400 border-signal-500/25',
  warn: 'bg-amber-400/10 text-amber-400 border-amber-400/30',
  fail: 'bg-danger-400/10 text-danger-400 border-danger-400/30',
  info: 'bg-ink-600/40 text-mist-300 border-ink-500/40',
  skipped: 'bg-ink-700/30 text-mist-400 border-ink-600/50',
};

export const STATUS_LABEL: Record<CheckStatus, string> = {
  ok: 'Pass',
  warn: 'Warn',
  fail: 'Fail',
  info: 'Info',
  skipped: 'Skipped',
};

export function prettyHost(url: string): string {
  try {
    const u = new URL(url);
    const path = u.pathname === '/' ? '' : u.pathname;
    return `${u.hostname}${path}`;
  } catch {
    return url;
  }
}

export function timeAgo(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  if (diff < 60_000) return 'just now';
  const mins = Math.floor(diff / 60_000);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(iso).toLocaleDateString();
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export function signed(n: number): string {
  return n > 0 ? `+${n}` : `${n}`;
}

export function scoreTone(score: number): { text: string; bar: string } {
  if (score >= 85) return { text: 'text-signal-400', bar: 'bg-signal-500' };
  if (score >= 70) return { text: 'text-lime-400', bar: 'bg-lime-400' };
  if (score >= 55) return { text: 'text-amber-400', bar: 'bg-amber-400' };
  if (score >= 40) return { text: 'text-orange-400', bar: 'bg-orange-400' };
  return { text: 'text-danger-400', bar: 'bg-danger-500' };
}

/** Pretty-print arbitrary JSON evidence, trimmed for readability. */
export function prettyJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function truncateMiddle(text: string, max = 42): string {
  if (text.length <= max) return text;
  const half = Math.floor((max - 1) / 2);
  return `${text.slice(0, half)}…${text.slice(-half)}`;
}

export function pluralize(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}
