#!/usr/bin/env node
/**
 * Print which Verdikt environment variables are set.
 * Useful before deploying: `npm run env:check`.
 * Never prints key values — only presence and a redacted hint.
 */
import { readFileSync, existsSync } from 'node:fs';

const GROUPS = [
  {
    title: 'Intelligence providers (all optional)',
    vars: [
      ['GOOGLE_SAFE_BROWSING_API_KEY', 'Google Safe Browsing v4'],
      ['GOOGLE_WEBRISK_API_KEY', 'Google Web Risk'],
      ['VIRUSTOTAL_API_KEY', 'VirusTotal'],
      ['URLSCAN_API_KEY', 'URLScan.io'],
      ['ABUSEIPDB_API_KEY', 'AbuseIPDB'],
      ['IPQUALITYSCORE_API_KEY', 'IPQualityScore'],
      ['URLVOID_API_KEY', 'URLVoid'],
      ['PHISHTANK_API_KEY', 'PhishTank'],
      ['OPENPHISH_API_KEY', 'OpenPhish (premium)'],
      ['URLQUERY_API_KEY', 'urlquery.net'],
      ['SCAMADVISER_API_KEY', 'ScamAdviser'],
      ['WHOISXML_API_KEY', 'WHOIS XML API (RDAP fallback)'],
    ],
  },
  {
    title: 'Platform (all optional)',
    vars: [
      ['DATABASE_URL', 'Postgres persistence'],
      ['RATE_LIMIT_PER_MINUTE', 'Rate limit per IP / minute'],
      ['NEXT_PUBLIC_SITE_URL', 'Canonical URL for metadata'],
    ],
  },
];

// Load .env.local if present (Next does this automatically; the CLI does not).
if (existsSync('.env.local')) {
  for (const line of readFileSync('.env.local', 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
}

const green = (s) => `\x1b[32m${s}\x1b[0m`;
const dim = (s) => `\x1b[2m${s}\x1b[0m`;
const yellow = (s) => `\x1b[33m${s}\x1b[0m`;

console.log('\nVerdikt environment check\n');
let configured = 0;
let optional = 0;

for (const group of GROUPS) {
  console.log(group.title);
  for (const [name, label] of group.vars) {
    const value = process.env[name];
    if (value && value.trim()) {
      configured++;
      const hint = value.length <= 6 ? '******' : `${value.slice(0, 3)}…${value.slice(-2)}`;
      console.log(`  ${green('✓')} ${name.padEnd(28)} ${dim(hint.padEnd(10))} ${label}`);
    } else {
      optional++;
      console.log(`  ${dim('○')} ${name.padEnd(28)} ${dim('—'.padEnd(10))} ${label}`);
    }
  }
  console.log('');
}

console.log(
  `${green(configured + ' set')} · ${dim(optional + ' unset (all optional)')}\n` +
    `Keyless sources that always run: DNS/TLS/RDAP, Spamhaus DBL/ZRD, SURBL, URLhaus, OpenPhish, CryptoScamDB, Wayback.\n`,
);
if (configured === 0) {
  console.log(
    yellow('No keys set — the site still runs a full scan with the keyless sources above.'),
  );
}
