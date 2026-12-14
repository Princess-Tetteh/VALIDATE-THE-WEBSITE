import tls from 'node:tls';
import net from 'node:net';

export interface CertificateInfo {
  subject: { CN?: string; O?: string };
  issuer: { CN?: string; O?: string };
  subjectAltName: string;
  validFrom: string;
  validTo: string;
  serialNumber: string;
  fingerprint256: string;
  /** Days until expiry (negative when already expired). */
  daysToExpiry: number;
  /** Days the certificate has been valid. */
  ageDays: number;
  /** DNS names from SAN. */
  dnsNames: string[];
}

export interface TlsInspection {
  ok: boolean;
  error?: { code: string; message: string };
  protocol?: string | null;
  cipher?: { name: string; version?: string } | null;
  certificate?: CertificateInfo | null;
  hostnameVerified?: boolean;
  hostnameMismatch?: boolean;
  selfSigned?: boolean;
  expired?: boolean;
  incompleteChain?: boolean;
  /** Whether the certificate's issuer looks like a public CA. */
  issuerOrganization?: string;
  durationMs: number;
}

/**
 * Connect with Node's TLS stack and inspect the presented certificate.
 *
 * We deliberately set `rejectUnauthorized: false` so we can *read* bad
 * certificates (self-signed, expired, mismatched) and report on them instead of
 * failing blind, then validate the certificate ourselves.
 */
export async function inspectTls(
  hostname: string,
  port = 443,
  timeoutMs = 6_000,
): Promise<TlsInspection> {
  const startedAt = Date.now();
  const bareHost = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(bareHost)) {
    // Certificates are issued to names; IP connections rarely verify.
  }

  return new Promise<TlsInspection>((resolve) => {
    let settled = false;
    const finish = (result: Omit<TlsInspection, 'durationMs'> & { durationMs?: number }) => {
      if (settled) return;
      settled = true;
      resolve({ ...result, durationMs: Date.now() - startedAt });
    };

    const socket = tls.connect(
      {
        host: bareHost,
        port,
        servername: net.isIP(bareHost) ? undefined : bareHost,
        rejectUnauthorized: false,
        timeout: timeoutMs,
        ALPNProtocols: ['h2', 'http/1.1'],
      },
      () => {
        try {
          const rawCert = socket.getPeerCertificate(true);
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          const authorized = socket.authorized;
          const authError = socket.authorizationError;

          if (!rawCert || Object.keys(rawCert).length === 0) {
            socket.end();
            finish({
              ok: false,
              error: { code: 'NO_CERTIFICATE', message: 'Server presented no certificate.' },
              durationMs: 0,
            });
            return;
          }

          const subject = (rawCert.subject ?? {}) as { CN?: string; O?: string };
          const issuer = (rawCert.issuer ?? {}) as { CN?: string; O?: string };
          const validTo = new Date(rawCert.valid_to);
          const validFrom = new Date(rawCert.valid_from);
          const now = Date.now();
          const dnsNames = String(rawCert.subjectaltname ?? '')
            .split(',')
            .map((part) => part.trim())
            .filter((part) => part.startsWith('DNS:'))
            .map((part) => part.slice(4));
          const fingerprint256 = rawCert.fingerprint256 ?? '';

          const errorCode = typeof authError === 'string' ? authError : '';
          const errorCodeName =
            typeof authError === 'string'
              ? authError
              : authError && typeof authError === 'object' && 'code' in authError
                ? String((authError as { code: unknown }).code)
                : '';

          const selfSigned =
            errorCodeName === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
            errorCodeName === 'SELF_SIGNED_CERT_IN_CHAIN' ||
            (subject.CN === issuer.CN &&
              subject.O === issuer.O &&
              !authorized &&
              /self/i.test(errorCodeName));

          const expired = validTo.getTime() < now || errorCodeName === 'CERT_HAS_EXPIRED';
          const hostnameMismatch = errorCodeName === 'ERR_TLS_CERT_ALTNAME_INVALID';
          const incompleteChain =
            errorCodeName === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
            errorCodeName === 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY' ||
            errorCodeName === 'UNABLE_TO_GET_ISSUER_CERT';

          socket.end();
          finish({
            ok: authorized,
            protocol,
            cipher: cipher ? { name: cipher.name, version: cipher.version } : null,
            certificate: {
              subject,
              issuer,
              subjectAltName: rawCert.subjectaltname ?? '',
              validFrom: validFrom.toISOString(),
              validTo: validTo.toISOString(),
              serialNumber: rawCert.serialNumber ?? '',
              fingerprint256,
              daysToExpiry: Math.round((validTo.getTime() - now) / 86_400_000),
              ageDays: Math.round((now - validFrom.getTime()) / 86_400_000),
              dnsNames,
            },
            hostnameVerified: authorized || hostnameMismatch === false,
            hostnameMismatch,
            selfSigned,
            expired,
            incompleteChain,
            issuerOrganization: issuer.O ?? issuer.CN ?? undefined,
            error: authorized
              ? undefined
              : {
                  code: errorCodeName || 'TLS_ERROR',
                  message: errorCode || 'Certificate verification failed.',
                },
          });
        } catch (error) {
          socket.destroy();
          finish({
            ok: false,
            error: { code: 'INSPECTION_FAILED', message: (error as Error).message },
            durationMs: 0,
          });
        }
      },
    );

    socket.once('error', (error: NodeJS.ErrnoException) => {
      finish({
        ok: false,
        error: {
          code: error.code ?? 'TLS_CONNECT_FAILED',
          message: error.message,
        },
        durationMs: 0,
      });
    });

    socket.once('timeout', () => {
      socket.destroy();
      finish({
        ok: false,
        error: { code: 'TLS_TIMEOUT', message: 'Connection timed out.' },
        durationMs: 0,
      });
    });
  });
}

const FREE_CA_HINTS = [
  "let's encrypt",
  'letsencrypt',
  'google trust services',
  'zerossl',
  'buypass',
  'actalis',
  'ssl.com',
  'sectigo',
  'digicert',
  'globalsign',
  'amazon',
  'cloudflare',
];

export function isKnownPublicCa(issuerOrg: string | undefined): boolean {
  if (!issuerOrg) return false;
  const lower = issuerOrg.toLowerCase();
  return FREE_CA_HINTS.some((hint) => lower.includes(hint));
}
