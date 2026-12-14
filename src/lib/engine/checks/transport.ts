import { isKnownPublicCa } from '@/lib/net/tls';
import { buildResult, skippedCheck, signal, type VerdictCheck } from '../registry';
import type { Signal } from '@/lib/types';

const META = {
  id: 'transport.tls.certificate',
  category: 'transport' as const,
  title: 'TLS certificate',
  description:
    'Inspects the certificate on port 443 for validity, issuer, hostname coverage and age.',
};

/** TLS certificate validity — the single most important transport signal. */
export const tlsCertificateCheck: VerdictCheck = {
  ...META,
  async run(ctx) {
    const tls = await ctx.tls();
    const signals: Signal[] = [];

    if (!tls.certificate) {
      if (tls.error?.code === 'BUDGET_EXHAUSTED') {
        return skippedCheck(META, 'The scan ran out of time before inspecting the certificate.');
      }
      const httpProbe = await ctx.httpProbe();
      const reachable = Boolean(httpProbe && httpProbe.status > 0);
      const lockout =
        tls.error?.code === 'CERT_REVOKED' || tls.error?.code === 'ERR_TLS_CERT_ALTNAME_INVALID';
      if (lockout) {
        signals.push(
          signal({
            id: 'transport.tls.blocked',
            category: 'transport',
            title: 'TLS handshake was rejected before we could read the certificate',
            summary:
              'The server closed the connection during the handshake (some security gateways do this to automated scanners). The certificate could not be verified.',
            weight: 6,
            severity: 'low',
            evidence: { error: tls.error },
          }),
        );
        return buildResult(META, signals);
      }
      if (
        !tls.error ||
        /ECONNREFUSED|ENOTFOUND|ETIMEDOUT|TLS_TIMEOUT|ECONNRESET|EPIPE/.test(tls.error.code)
      ) {
        signals.push(
          signal({
            id: 'transport.tls.missing',
            category: 'transport',
            title: 'No HTTPS certificate could be inspected',
            summary: reachable
              ? 'The site is reachable but did not complete a TLS handshake on port 443.'
              : 'No TLS endpoint answered on port 443 — the site may not support HTTPS.',
            weight: 20,
            severity: 'high',
            evidence: { error: tls.error ?? null, reachable },
          }),
        );
      }
      return buildResult(META, signals);
    }

    const cert = tls.certificate;
    const daysToExpiry = cert.daysToExpiry;
    const evidence = {
      subject: cert.subject,
      issuer: cert.issuer,
      validFrom: cert.validFrom,
      validTo: cert.validTo,
      daysToExpiry,
      ageDays: cert.ageDays,
      dnsNames: cert.dnsNames.slice(0, 12),
      protocol: tls.protocol,
      cipher: tls.cipher,
      selfSigned: tls.selfSigned,
    };

    if (tls.expired || daysToExpiry < 0) {
      signals.push(
        signal({
          id: 'transport.tls.expired',
          category: 'transport',
          title: 'Certificate has expired',
          summary: `The certificate expired ${Math.abs(daysToExpiry)} days ago. Browsers will show a full-page security warning.`,
          weight: 30,
          severity: 'critical',
          evidence,
        }),
      );
    } else if (daysToExpiry <= 7) {
      signals.push(
        signal({
          id: 'transport.tls.expiring',
          category: 'transport',
          title: 'Certificate expires within days',
          summary: `The certificate expires in ${daysToExpiry} days.`,
          weight: 6,
          severity: 'medium',
          evidence,
        }),
      );
    } else if (daysToExpiry <= 21) {
      signals.push(
        signal({
          id: 'transport.tls.expiring-soon',
          category: 'transport',
          title: 'Certificate expires soon',
          summary: `The certificate expires in ${daysToExpiry} days.`,
          weight: 2,
          severity: 'low',
          evidence,
        }),
      );
    }

    if (tls.selfSigned) {
      signals.push(
        signal({
          id: 'transport.tls.self-signed',
          category: 'transport',
          title: 'Self-signed certificate',
          summary: 'The site signs its own certificate, so visitors cannot verify who operates it.',
          weight: 25,
          severity: 'high',
          evidence,
        }),
      );
    }

    if (tls.hostnameMismatch) {
      signals.push(
        signal({
          id: 'transport.tls.hostname-mismatch',
          category: 'transport',
          title: 'Certificate is for a different domain',
          summary: `The certificate does not cover ${ctx.target.hostname}. This is a common sign of a copycat or misconfigured site.`,
          weight: 28,
          severity: 'high',
          evidence: { ...evidence, hostname: ctx.target.hostname },
        }),
      );
    }

    if (tls.incompleteChain && !tls.selfSigned) {
      signals.push(
        signal({
          id: 'transport.tls.incomplete-chain',
          category: 'transport',
          title: 'Incomplete certificate chain',
          summary:
            'The server did not send intermediate certificates; some visitors will see trust errors.',
          weight: 10,
          severity: 'medium',
          evidence,
        }),
      );
    }

    if (
      !tls.ok &&
      !tls.expired &&
      !tls.selfSigned &&
      !tls.hostnameMismatch &&
      !tls.incompleteChain
    ) {
      signals.push(
        signal({
          id: 'transport.tls.untrusted',
          category: 'transport',
          title: 'Certificate is not trusted',
          summary: `Certificate verification failed (${tls.error?.code ?? 'unknown error'}).`,
          weight: 22,
          severity: 'high',
          evidence: { ...evidence, error: tls.error },
        }),
      );
    }

    if (tls.ok && !tls.expired && !tls.selfSigned && !tls.hostnameMismatch) {
      const ca = tls.issuerOrganization ?? cert.issuer.O ?? cert.issuer.CN ?? '';
      signals.push(
        signal({
          id: 'transport.tls.valid',
          category: 'transport',
          title: `Valid certificate issued by ${ca || 'a public CA'}`,
          summary: `The certificate is valid for ${ctx.target.hostname} and expires in ${daysToExpiry} days.`,
          weight: -8,
          severity: 'info',
          evidence: { ...evidence, knownCa: isKnownPublicCa(ca) },
        }),
      );
    }

    if (cert.ageDays <= 1) {
      signals.push(
        signal({
          id: 'transport.tls.brand-new',
          category: 'transport',
          title: 'Certificate was issued less than a day ago',
          summary:
            'A brand-new certificate can indicate a brand-new site, which is common for short-lived scam pages.',
          weight: 6,
          severity: 'low',
          evidence: { ageDays: cert.ageDays, validFrom: cert.validFrom },
        }),
      );
    }

    return buildResult(META, signals, { data: evidence });
  },
};

const HTTPS_META = {
  id: 'transport.https.enforcement',
  category: 'transport' as const,
  title: 'HTTPS enforcement',
  description: 'Checks whether the site redirects unencrypted HTTP traffic to HTTPS.',
};

/** HTTPS enforcement — does http:// redirect to https://? */
export const httpsEnforcementCheck: VerdictCheck = {
  ...HTTPS_META,
  async run(ctx) {
    const signals: Signal[] = [];
    const http = await ctx.httpProbe();
    if (!http || http.status === 0) {
      if (ctx.target.scheme === 'http') {
        const httpsProbe = await ctx.page();
        const httpsWorks = Boolean(
          httpsProbe && httpsProbe.finalUrl.startsWith('https://') && httpsProbe.status > 0,
        );
        if (!httpsWorks) {
          signals.push(
            signal({
              id: 'transport.https.plain-http',
              category: 'transport',
              title: 'Site is served over plain HTTP',
              summary:
                'The address uses http:// and HTTPS is not available. Anything typed here can be read in transit.',
              weight: 18,
              severity: 'high',
              evidence: { error: http?.error ?? null },
            }),
          );
          return buildResult(HTTPS_META, signals);
        }
      }
      return skippedCheck(
        HTTPS_META,
        'Could not reach the http:// endpoint to test HTTPS redirects.',
      );
    }

    const finalHttps = http.finalUrl.startsWith('https://');
    const permanent =
      http.redirects.length > 0 &&
      http.redirects.every((r) => r.status === 301 || r.status === 308);

    if (finalHttps) {
      signals.push(
        signal({
          id: 'transport.https.redirects',
          category: 'transport',
          title: permanent ? 'HTTP redirects permanently to HTTPS' : 'HTTP redirects to HTTPS',
          summary: `Visitors typing http:// are sent to the encrypted version (${permanent ? '301/308' : 'temporary redirect'}).`,
          weight: permanent ? -4 : -1,
          severity: 'info',
          evidence: { redirects: http.redirects.slice(0, 4), status: http.status },
        }),
      );
    } else {
      signals.push(
        signal({
          id: 'transport.https.not-enforced',
          category: 'transport',
          title: 'HTTP does not redirect to HTTPS',
          summary:
            'The unencrypted version of the site loads without upgrading the connection. Traffic can be intercepted.',
          weight: 14,
          severity: 'medium',
          evidence: {
            status: http.status,
            finalUrl: http.finalUrl,
            redirects: http.redirects.slice(0, 4),
          },
        }),
      );
    }

    return buildResult(HTTPS_META, signals);
  },
};

export function transportChecks(): VerdictCheck[] {
  return [tlsCertificateCheck, httpsEnforcementCheck];
}
