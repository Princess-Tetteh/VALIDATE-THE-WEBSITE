import type { Category, CheckResult, IntelSummary, Report, Signal } from '@/lib/types';
import { computeScore, ENGINE_VERSION } from './scoring';

export const DEMO_TARGETS = [
  {
    target: 'https://quick-profit-2x.example/',
    label: 'Investment scam',
    description: 'A 6-day-old domain promising to double your Bitcoin.',
  },
  {
    target: 'https://trendy-deals-outlet.example/',
    label: 'Shaky store',
    description: 'A three-month-old "official outlet" with no refund policy.',
  },
  {
    target: 'https://established-bank.example/',
    label: 'Legitimate site',
    description: 'An established, well-configured business website.',
  },
] as const;

interface DemoSpec {
  target: string;
  hostname: string;
  registeredDaysAgo: number | null;
  tlsValid: boolean;
  httpsEnforced: boolean;
  headersGood: boolean;
  words: number;
  hasForms: boolean;
  phrases: {
    id: string;
    title: string;
    summary: string;
    weight: number;
    severity: Signal['severity'];
  }[];
  reputationClean: boolean;
  waybackSnapshots: number;
  commerce: Signal[];
  extra: Signal[];
}

const SPECS: DemoSpec[] = [
  {
    target: 'https://quick-profit-2x.example/',
    hostname: 'quick-profit-2x.example',
    registeredDaysAgo: 6,
    tlsValid: true,
    httpsEnforced: true,
    headersGood: false,
    words: 38,
    hasForms: true,
    phrases: [
      {
        id: 'content.phrases.crypto-doubling',
        title: 'Guaranteed-profit investment pitch',
        summary:
          'Pages promising guaranteed or multiplied returns are the textbook signature of investment fraud.',
        weight: 24,
        severity: 'high',
      },
      {
        id: 'content.phrases.prize-bait',
        title: 'Prize or giveaway bait',
        summary: 'Unexpected "you won" pages exist to harvest personal details and payment info.',
        weight: 16,
        severity: 'medium',
      },
      {
        id: 'content.phrases.urgency',
        title: 'Urgent account-threat language',
        summary: 'Pressure to act fast is designed to stop you from thinking or verifying.',
        weight: 10,
        severity: 'medium',
      },
    ],
    reputationClean: false,
    waybackSnapshots: 0,
    commerce: [
      {
        id: 'commerce.payment.crypto-wallet',
        category: 'commerce',
        title: 'Publishes a crypto wallet address for payments',
        summary:
          'Crypto payments are irreversible. Scam shops frequently demand them because victims cannot charge back.',
        weight: 18,
        severity: 'medium',
        evidence: {
          wallets: [
            { name: 'Bitcoin (bech32)', address: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh' },
          ],
        },
      },
    ],
    extra: [
      {
        id: 'domain.name.heuristics-suspicious',
        category: 'domain',
        title: 'Multiple bait keywords in the address',
        summary: 'The address contains quick, profit — words scammers stack to create urgency.',
        weight: 12,
        severity: 'medium',
      },
    ],
  },
  {
    target: 'https://trendy-deals-outlet.example/',
    hostname: 'trendy-deals-outlet.example',
    registeredDaysAgo: 84,
    tlsValid: true,
    httpsEnforced: false,
    headersGood: false,
    words: 260,
    hasForms: true,
    phrases: [
      {
        id: 'content.phrases.urgency',
        title: 'Urgent account-threat language',
        summary: 'Pressure to act fast is designed to stop you from thinking or verifying.',
        weight: 10,
        severity: 'medium',
      },
    ],
    reputationClean: true,
    waybackSnapshots: 3,
    commerce: [
      {
        id: 'commerce.policy.missing',
        category: 'commerce',
        title: 'Sells products but has no visible refund or terms policy',
        summary:
          'Real shops publish refund, shipping and privacy policies. Their absence is a top predictor of fraudulent stores.',
        weight: 14,
        severity: 'medium',
      },
      {
        id: 'commerce.payment.unknown',
        category: 'commerce',
        title: 'No recognised payment processor detected',
        summary:
          'A store taking payments does not load Stripe, PayPal, Square or any mainstream gateway.',
        weight: 10,
        severity: 'medium',
      },
    ],
    extra: [],
  },
  {
    target: 'https://established-bank.example/',
    hostname: 'established-bank.example',
    registeredDaysAgo: 365 * 12,
    tlsValid: true,
    httpsEnforced: true,
    headersGood: true,
    words: 1400,
    hasForms: false,
    phrases: [],
    reputationClean: true,
    waybackSnapshots: 320,
    commerce: [],
    extra: [],
  },
];

function check(
  id: string,
  category: Category,
  title: string,
  description: string,
  signals: Signal[],
): CheckResult {
  const worst = Math.max(0, ...signals.filter((s) => !s.skipped).map((s) => s.weight));
  return {
    id,
    category,
    title,
    description,
    status: signals.every((s) => s.skipped)
      ? 'skipped'
      : worst >= 25
        ? 'fail'
        : worst >= 8
          ? 'warn'
          : 'ok',
    risk: signals.filter((s) => !s.skipped && s.weight > 0).reduce((a, s) => a + s.weight, 0),
    signals,
    durationMs: 0,
  };
}

function sig(
  id: string,
  category: Category,
  title: string,
  summary: string,
  weight: number,
  severity: Signal['severity'],
): Signal {
  return { id, category, title, summary, weight, severity };
}

function buildChecks(spec: DemoSpec): CheckResult[] {
  const checks: CheckResult[] = [];

  // Transport
  checks.push(
    check(
      'transport.tls.certificate',
      'transport',
      'TLS certificate',
      'Inspects the certificate on port 443.',
      [
        spec.tlsValid
          ? sig(
              'transport.tls.valid',
              'transport',
              'Valid certificate issued by Let’s Encrypt',
              'The certificate is valid for the hostname.',
              -8,
              'info',
            )
          : sig(
              'transport.tls.missing',
              'transport',
              'No HTTPS certificate could be inspected',
              'No TLS endpoint answered on port 443.',
              20,
              'high',
            ),
      ],
    ),
  );
  checks.push(
    check(
      'transport.https.enforcement',
      'transport',
      'HTTPS enforcement',
      'Checks HTTPS redirects.',
      [
        spec.httpsEnforced
          ? sig(
              'transport.https.redirects',
              'transport',
              'HTTP redirects permanently to HTTPS',
              'Visitors typing http:// are sent to the encrypted version.',
              -4,
              'info',
            )
          : sig(
              'transport.https.not-enforced',
              'transport',
              'HTTP does not redirect to HTTPS',
              'Traffic can be intercepted.',
              14,
              'medium',
            ),
      ],
    ),
  );

  // Domain
  if (spec.registeredDaysAgo !== null) {
    const days = spec.registeredDaysAgo;
    const ageSignal =
      days <= 7
        ? sig(
            'domain.age.under-week',
            'domain',
            'Domain registered less than a week ago',
            'Scam sites are typically days old.',
            30,
            'high',
          )
        : days <= 90
          ? sig(
              'domain.age.under-quarter',
              'domain',
              'Domain registered less than three months ago',
              'A young domain.',
              12,
              'medium',
            )
          : sig(
              'domain.age.over-five-years',
              'domain',
              `Domain has existed for ${Math.floor(days / 365)} years`,
              'A long-standing registration is a meaningful sign of permanence.',
              -10,
              'info',
            );
    checks.push(
      check(
        'domain.rdap.age',
        'domain',
        'Domain registration age',
        'Reads the registration date from RDAP.',
        [ageSignal],
      ),
    );
  }

  // Content
  checks.push(
    check(
      'content.text.patterns',
      'content',
      'Scam language patterns',
      'Looks for classic scam phrasing.',
      [
        ...spec.phrases.map((p) => sig(p.id, 'content', p.title, p.summary, p.weight, p.severity)),
        ...(spec.phrases.length === 0
          ? [
              sig(
                'content.text.clean',
                'content',
                'No scam language patterns found',
                'Nothing in the copy matches known fraud scripts.',
                -4,
                'info',
              ),
            ]
          : []),
      ],
    ),
  );
  checks.push(
    check(
      'content.forms.credentials',
      'content',
      'Credential & payment forms',
      'Inspects forms for credential theft.',
      [
        ...(spec.hasForms
          ? [
              sig(
                'content.forms.mixed',
                'content',
                'Page collects personal information',
                'A form on the page asks for user input.',
                2,
                'low',
              ),
            ]
          : []),
      ],
    ),
  );
  checks.push(
    check(
      'content.quality',
      'content',
      'Page quality & polish',
      'Thin content and unfinished templates.',
      [
        ...(spec.words < 80
          ? [
              sig(
                'content.quality.thin',
                'content',
                `Almost no readable content (${spec.words} words)`,
                'Real businesses explain themselves.',
                12,
                'medium',
              ),
            ]
          : [
              sig(
                'content.quality.substantial',
                'content',
                'Substantial, well-formed page',
                `The page has ${spec.words} words of content.`,
                -5,
                'info',
              ),
            ]),
        ...(!spec.headersGood && spec.words < 80
          ? [
              sig(
                'content.quality.placeholder',
                'content',
                'Unfinished template text on the page',
                'Placeholder text suggests a hastily cloned template.',
                12,
                'medium',
              ),
            ]
          : []),
      ],
    ),
  );

  // Reputation
  checks.push(
    check(
      'reputation.wayback.history',
      'reputation',
      'Web archive history',
      'Internet Archive history.',
      [
        spec.waybackSnapshots === 0
          ? sig(
              'reputation.wayback.never-archived',
              'reputation',
              'Never archived by the Internet Archive',
              'Common for brand-new scam domains.',
              12,
              'medium',
            )
          : spec.waybackSnapshots >= 40
            ? sig(
                'reputation.wayback.well-archived',
                'reputation',
                `Archived ${spec.waybackSnapshots}+ times`,
                'A long archive history indicates an established website.',
                -8,
                'info',
              )
            : sig(
                'reputation.wayback.some-history',
                'reputation',
                `Archived ${spec.waybackSnapshots} times`,
                'The domain has a small archive history.',
                -2,
                'info',
              ),
      ],
    ),
  );
  checks.push(
    check('reputation.virustotal', 'reputation', 'VirusTotal', 'Aggregated malware detections.', [
      spec.reputationClean
        ? sig(
            'reputation.virustotal.clean',
            'reputation',
            'Clean across 94 security vendors',
            'VirusTotal has no detections for this site.',
            -8,
            'info',
          )
        : sig(
            'reputation.virustotal.malicious',
            'reputation',
            'Flagged by 7 of 94 security vendors',
            'Multiple vendors mark this site as malicious.',
            33,
            'critical',
          ),
    ]),
  );

  // Infrastructure
  checks.push(
    check(
      'infrastructure.headers.security',
      'infrastructure',
      'Security headers',
      'HSTS, CSP, cookie flags.',
      [
        spec.headersGood
          ? sig(
              'infrastructure.headers.good',
              'infrastructure',
              '5 security headers configured',
              'The server sets HSTS, CSP and clickjacking protection.',
              -5,
              'info',
            )
          : sig(
              'infrastructure.headers.none',
              'infrastructure',
              'No modern security headers at all',
              'Typical of a quick throwaway page.',
              12,
              'medium',
            ),
      ],
    ),
  );
  checks.push(
    check(
      'infrastructure.mixed-content',
      'infrastructure',
      'Mixed content & third-party resources',
      'Insecure subresources and trackers.',
      [],
    ),
  );
  checks.push(
    check(
      'infrastructure.hosting',
      'infrastructure',
      'Hosting footprint',
      'IP geolocation and ASN.',
      [],
    ),
  );
  checks.push(
    check(
      'infrastructure.server.response',
      'infrastructure',
      'Server response',
      'Status codes and banners.',
      [
        sig(
          'infrastructure.status.ok',
          'infrastructure',
          'Server responded normally',
          'HTTP 200 with a small HTML document.',
          0,
          'info',
        ),
      ],
    ),
  );

  // Commerce
  checks.push(
    check(
      'commerce.payments',
      'commerce',
      'Payments & store practices',
      'Payment methods and store practices.',
      spec.commerce,
    ),
  );

  // Extra domain heuristics
  for (const signal of spec.extra) {
    checks.push(
      check(
        `domain.demo.${signal.id}`,
        'domain',
        'Domain name heuristics',
        'Domain name patterns.',
        [signal],
      ),
    );
  }

  return checks;
}

function summarizeIntel(name: string, spec: DemoSpec): IntelSummary {
  return spec.reputationClean
    ? { provider: name, available: true, malicious: 0, suspicious: 0, harmless: 60, undetected: 34 }
    : {
        provider: name,
        available: true,
        malicious: 7,
        suspicious: 2,
        harmless: 20,
        undetected: 65,
      };
}

/** Build a complete, deterministic demo report for a demo target. */
export function createDemoReport(target: string): Report {
  const spec = SPECS.find((s) => s.target === target) ?? SPECS[0]!;
  const checks = buildChecks(spec);
  const score = computeScore({ checks });
  const createdAt = new Date().toISOString();
  return {
    id: `demo-${spec.hostname}`,
    target: spec.target,
    createdAt,
    durationMs: 1200,
    verdict: score.verdict,
    categories: score.categories,
    checks,
    signals: checks.flatMap((c) => c.signals),
    topRisks: score.topRisks.filter((s) => s.weight > 0).slice(0, 4),
    highlights: score.highlights.filter((s) => s.weight < 0).slice(0, 4),
    intel: summarizeIntel('virustotal', spec),
    meta: {
      engineVersion: ENGINE_VERSION,
      mode: 'demo',
      keys: [
        { provider: 'VirusTotal', configured: spec.reputationClean },
        { provider: 'Google Safe Browsing', configured: false },
      ],
    },
  };
}
