import type { IntelSummary, Signal } from '@/lib/types';

export interface ProviderContext {
  target: string;
  hostname: string;
  registrableDomain: string | null;
  url: string;
  signal?: AbortSignal;
}

/**
 * One external intelligence source.
 *
 * Every provider is optional: missing credentials never break a scan — the
 * provider simply reports `available: false` and no signals are emitted.
 */
export interface IntelProvider {
  /** Stable id, e.g. `virustotal`. */
  id: string;
  /** Human name shown in the UI, e.g. `VirusTotal`. */
  name: string;
  description: string;
  /** Env var names that unlock this provider. */
  envKeys: string[];
  /** Where to get a key (for the setup docs / UI hint). */
  docsUrl: string;
  isConfigured(): boolean;
  run(ctx: ProviderContext): Promise<IntelProviderResult>;
}

export interface IntelProviderResult {
  provider: string;
  available: boolean;
  skippedReason?: string;
  summary: IntelSummary;
  signals: Signal[];
  raw?: Record<string, unknown>;
}

export function emptySummary(provider: string, available = false): IntelSummary {
  return {
    provider,
    available,
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
  };
}
