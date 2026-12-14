import type { VerdictCheck } from '../registry';
import { transportChecks } from './transport';
import {
  brandImpersonationCheck,
  dnsSetupCheck,
  domainAgeCheck,
  domainNameCheck,
  redirectChainCheck,
} from './domain';
import { contentTextCheck, formsCheck } from './content';
import { contactCheck, contentQualityCheck } from './content-more';
import { reputationProviderChecks } from './reputation';
import {
  hostingCheck,
  mixedContentCheck,
  securityHeadersCheck,
  serverResponseCheck,
} from './infrastructure';
import { commerceCheck } from './commerce';

/**
 * The full Verdikt check suite.
 * Order matters for the UI — grouped by category and importance.
 */
export function allChecks(): VerdictCheck[] {
  return [
    ...transportChecks(),
    domainAgeCheck,
    brandImpersonationCheck,
    domainNameCheck,
    redirectChainCheck,
    dnsSetupCheck,
    contentTextCheck,
    formsCheck,
    contentQualityCheck,
    contactCheck,
    ...reputationProviderChecks(),
    securityHeadersCheck,
    mixedContentCheck,
    hostingCheck,
    serverResponseCheck,
    commerceCheck,
  ];
}

export const CHECK_MANIFEST = [
  { id: 'transport.tls.certificate', category: 'transport', title: 'TLS certificate', live: true },
  {
    id: 'transport.https.enforcement',
    category: 'transport',
    title: 'HTTPS enforcement',
    live: true,
  },
  { id: 'domain.rdap.age', category: 'domain', title: 'Domain registration age', live: true },
  {
    id: 'domain.brand.impersonation',
    category: 'domain',
    title: 'Brand impersonation',
    live: false,
  },
  {
    id: 'domain.name.heuristics',
    category: 'domain',
    title: 'Domain name heuristics',
    live: false,
  },
  {
    id: 'transport.redirects.chain',
    category: 'transport',
    title: 'Redirect behaviour',
    live: true,
  },
  { id: 'domain.nameservers', category: 'domain', title: 'DNS providers & mail', live: true },
  { id: 'content.text.patterns', category: 'content', title: 'Scam language patterns', live: true },
  {
    id: 'content.forms.credentials',
    category: 'content',
    title: 'Credential & payment forms',
    live: true,
  },
  { id: 'content.quality', category: 'content', title: 'Page quality & polish', live: true },
  {
    id: 'content.contacts.presence',
    category: 'content',
    title: 'Contact & legal identity',
    live: true,
  },
  {
    id: 'reputation.wayback.history',
    category: 'reputation',
    title: 'Web archive history',
    live: true,
  },
  { id: 'reputation.dnsbl', category: 'reputation', title: 'DNS blocklists', live: true },
  { id: 'reputation.cryptoscamdb', category: 'reputation', title: 'CryptoScamDB', live: true },
  {
    id: 'infrastructure.headers.security',
    category: 'infrastructure',
    title: 'Security headers',
    live: true,
  },
  {
    id: 'infrastructure.mixed-content',
    category: 'infrastructure',
    title: 'Mixed content & third-party resources',
    live: true,
  },
  {
    id: 'infrastructure.hosting',
    category: 'infrastructure',
    title: 'Hosting footprint',
    live: true,
  },
  {
    id: 'infrastructure.server.response',
    category: 'infrastructure',
    title: 'Server response',
    live: true,
  },
  {
    id: 'commerce.payments',
    category: 'commerce',
    title: 'Payments & store practices',
    live: true,
  },
] as const;
