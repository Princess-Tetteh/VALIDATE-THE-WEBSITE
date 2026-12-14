/** Small, dependency-free helpers shared across the server code. */

const SECRET_PATTERN =
  /([?&](?:key|api_?key|token|apikey|api-key|secret|password|passwd|pwd|auth|sig|signature)=)[^&#\s]+/gi;

/** Remove credentials/API keys from a URL before it is stored or logged. */
export function redactUrl(input: string): string {
  return input.replace(SECRET_PATTERN, '$1[REDACTED]');
}

/** Redact a secret value for logs, keeping a short tail for identification. */
export function redactSecret(value: string): string {
  if (value.length <= 6) return '******';
  return `${value.slice(0, 3)}…${value.slice(-2)}`;
}

/** Parse a comma-separated env list into a lowercased array. */
export function splitList(value: string | undefined | null): string[] {
  if (!value) return [];
  return value
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

/** A tiny deterministic hash (FNV-1a, 32-bit) for non-cryptographic ids. */
export function fnv1a(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

/** Safe JSON serialisation for evidence payloads. */
export function toJsonSafe<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}
