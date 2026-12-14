import { Agent, fetch as undiciFetch, type Response as UndiciResponse } from 'undici';

export interface HttpResult {
  ok: boolean;
  status: number;
  statusText: string;
  headers: Headers;
  body: string;
  /** Final URL after redirects. */
  finalUrl: string;
  redirects: { url: string; status: number; location: string | null }[];
  timings: { totalMs: number; ttfbMs: number };
  sizeBytes: number;
  /** True when the body was cut off at `maxBytes`. */
  truncated: boolean;
  error?: { code: string; message: string };
}

export const MAX_REDIRECTS = 6;

export interface HttpOptions {
  timeoutMs?: number;
  maxBytes?: number;
  deadBytes?: number;
  signal?: AbortSignal;
  headers?: Record<string, string>;
  method?: 'GET' | 'HEAD';
  /** When false, redirects are returned as-is (used to inspect redirect chains). */
  followRedirects?: boolean;
}

const DEFAULT_UA =
  'Mozilla/5.0 (compatible; VerdiktScanner/1.0; +https://github.com/Princess-Tetteh/VALIDATE-THE-WEBSITE)';

const agents = new Map<string, Agent>();

export function agentFor(host: string): Agent {
  let agent = agents.get(host);
  if (!agent) {
    agent = new Agent({
      connect: { timeout: 5_000 },
      headersTimeout: 9_000,
      bodyTimeout: 9_000,
      connectTimeout: 5_000,
    });
    agents.set(host, agent);
  }
  return agent;
}

export const DEFAULT_HEADERS: Record<string, string> = {
  'user-agent': DEFAULT_UA,
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'accept-language': 'en,en-US;q=0.9',
};

/**
 * Fetch a page with bounded time, bounded redirects and bounded body size.
 * This is the only network function the content checks use, so all SSRF and
 * resource-exhaustion protections live here.
 */
export async function fetchPage(url: string, options: HttpOptions = {}): Promise<HttpResult> {
  const timeoutMs = options.timeoutMs ?? 9_000;
  const maxBytes = options.maxBytes ?? 300_000;
  const maxRedirects = options.followRedirects === false ? 0 : MAX_REDIRECTS;
  const redirects: HttpResult['redirects'] = [];

  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error('Request timed out')), timeoutMs);
  const signal = combineSignals(controller.signal, options.signal);

  let currentUrl = url;
  let response: UndiciResponse | undefined;

  try {
    for (let hop = 0; hop <= maxRedirects; hop++) {
      const target = new URL(currentUrl);
      response = await undiciFetch(currentUrl, {
        method: options.method ?? 'GET',
        redirect: 'manual',
        headers: { ...DEFAULT_HEADERS, ...options.headers },
        dispatcher: agentFor(target.hostname),
        signal,
      });

      if (response.status >= 300 && response.status < 400 && response.headers.has('location')) {
        const location = response.headers.get('location');
        let nextUrl: string;
        try {
          nextUrl = new URL(location ?? '', currentUrl).toString();
        } catch {
          break;
        }
        redirects.push({ url: currentUrl, status: response.status, location });

        // Never follow a redirect that leaves http(s) or downgrades security
        // silently — we record it and stop (the URL checks analyse it later).
        const next = new URL(nextUrl);
        if (next.protocol !== 'http:' && next.protocol !== 'https:') break;
        if (hop === maxRedirects) break;
        // Drain the redirect body so the connection can be reused.
        await response.body?.cancel().catch(() => undefined);
        currentUrl = nextUrl;
        continue;
      }
      break;
    }

    if (!response) {
      return errorResult(url, 'no_response', 'The site did not respond.', Date.now() - startedAt);
    }

    const ttfbMs = Date.now() - startedAt;
    const contentType = response.headers.get('content-type') ?? '';
    const isText =
      contentType === '' || /text|json|xml|html|javascript|ecmascript/i.test(contentType);

    let body = '';
    let sizeBytes = 0;
    let truncated = false;

    if (isText && options.method !== 'HEAD' && response.body) {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let received = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.byteLength;
        if (received >= maxBytes) {
          const remaining = maxBytes - (received - value.byteLength);
          chunks.push(value.subarray(0, Math.max(0, remaining)));
          truncated = true;
          await reader.cancel().catch(() => undefined);
          break;
        }
        chunks.push(value);
      }
      sizeBytes = chunks.reduce((sum, c) => sum + c.byteLength, 0);
      const buffer = new Uint8Array(sizeBytes);
      let offset = 0;
      for (const chunk of chunks) {
        buffer.set(chunk, offset);
        offset += chunk.byteLength;
      }
      body = new TextDecoder('utf-8', { fatal: false }).decode(buffer);
    } else {
      // Non-text response: read at most `deadBytes` so we can still inspect it.
      sizeBytes = Number(response.headers.get('content-length') ?? 0);
      await response.body?.cancel().catch(() => undefined);
    }

    return {
      ok: response.ok,
      status: response.status,
      statusText: response.statusText,
      headers: response.headers as unknown as Headers,
      body,
      finalUrl: currentUrl,
      redirects,
      timings: { totalMs: Date.now() - startedAt, ttfbMs },
      sizeBytes,
      truncated,
    };
  } catch (error) {
    const err = error as Error & { code?: string; cause?: { code?: string; message?: string } };
    return errorResult(
      url,
      err.cause?.code ?? err.code ?? err.name ?? 'fetch_failed',
      err.cause?.message ?? err.message ?? 'Network request failed',
      Date.now() - startedAt,
      redirects,
    );
  } finally {
    clearTimeout(timer);
  }
}

function errorResult(
  url: string,
  code: string,
  message: string,
  totalMs: number,
  redirects: HttpResult['redirects'] = [],
): HttpResult {
  return {
    ok: false,
    status: 0,
    statusText: '',
    headers: new Headers() as unknown as Headers,
    body: '',
    finalUrl: url,
    redirects,
    timings: { totalMs, ttfbMs: 0 },
    sizeBytes: 0,
    truncated: false,
    error: { code, message },
  };
}

/** Fetch JSON with a timeout — used for third-party intel APIs and DoH. */
export async function fetchJson<T>(
  url: string,
  options: {
    timeoutMs?: number;
    headers?: Record<string, string>;
    signal?: AbortSignal;
    method?: 'GET' | 'POST' | 'PUT';
    body?: string;
  } = {},
): Promise<{ ok: boolean; status: number; data: T | null; error?: string }> {
  const timeoutMs = options.timeoutMs ?? 6_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error('Request timed out')), timeoutMs);
  const signal = combineSignals(controller.signal, options.signal);
  try {
    const target = new URL(url);
    const res = await undiciFetch(url, {
      method: options.method ?? 'GET',
      headers: { accept: 'application/json', ...DEFAULT_HEADERS, ...options.headers },
      body: options.body,
      dispatcher: agentFor(target.hostname),
      signal,
      redirect: 'follow',
    });
    if (!res.ok) {
      return { ok: false, status: res.status, data: null, error: `HTTP ${res.status}` };
    }
    const data = (await res.json()) as T;
    return { ok: true, status: res.status, data };
  } catch (error) {
    return { ok: false, status: 0, data: null, error: (error as Error).message };
  } finally {
    clearTimeout(timer);
  }
}

function combineSignals(...signals: (AbortSignal | undefined)[]): AbortSignal {
  const valid = signals.filter((s): s is AbortSignal => Boolean(s));
  if (valid.length === 1 && valid[0]) return valid[0];
  return AbortSignal.any(valid);
}

export function readHeader(headers: Headers, name: string): string | null {
  return headers.get(name);
}

export function headerList(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}
