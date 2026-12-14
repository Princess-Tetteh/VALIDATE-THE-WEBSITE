#!/usr/bin/env node
/**
 * Verdikt CLI — scan any website from your terminal.
 *
 *   npx tsx scripts/scan.mjs example.com
 *   npx tsx scripts/scan.mjs https://shop.example.com --json
 *   npx tsx scripts/scan.mjs example.com --quiet   # one-line verdict
 *
 * Requires the source checkout (imports the engine directly). For a hosted
 * deployment, call the HTTP API instead:
 *   curl "https://your-app.vercel.app/api/scan?target=example.com"
 */
import { scanTarget } from '../src/lib/engine/scan.ts';

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('--')));
const target = args.find((a) => !a.startsWith('--'));

if (!target || flags.has('--help') || flags.has('-h')) {
  console.log(
    [
      '',
      '  verdikt — know if a website is a scam before you trust it',
      '',
      '  Usage:',
      '    npx tsx scripts/scan.mjs <url> [--json] [--quiet] [--all]',
      '',
      '  Options:',
      '    --json    print the full JSON report',
      '    --quiet   print only the verdict line',
      '    --all     include skipped checks in the report view',
      '',
    ].join('\n'),
  );
  process.exit(target ? 0 : 1);
}

const GREEN = '\x1b[32m';
const LIME = '\x1b[33m';
const AMBER = '\x1b[33m';
const RED = '\x1b[31m';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const RESET = '\x1b[0m';

const colorFor = (band) =>
  ({ safe: GREEN, caution: LIME, suspicious: AMBER, danger: RED })[band] ?? DIM;

const outcome = await scanTarget(target);

if (!outcome.ok) {
  console.error(`\n  ✗ ${outcome.error}\n`);
  process.exit(2);
}

const report = outcome.report;

if (flags.has('--json')) {
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  process.exit(report.verdict.band === 'danger' ? 1 : 0);
}

const c = colorFor(report.verdict.band);

if (flags.has('--quiet')) {
  console.log(
    `${report.verdict.grade} ${report.verdict.score}/100 ${report.verdict.label} — ${report.target}`,
  );
  process.exit(report.verdict.band === 'danger' ? 1 : 0);
}

const bar = (score) => {
  const filled = Math.round(score / 5);
  return '█'.repeat(filled) + '░'.repeat(20 - filled);
};

console.log('');
console.log(`  ${BOLD}${report.target}${RESET}`);
console.log('  ' + '─'.repeat(Math.min(64, report.target.length + 4)));
console.log('');
console.log(
  `  ${c}${BOLD}${report.verdict.grade} · ${report.verdict.label}${RESET}  ${bar(report.verdict.score)} ${c}${report.verdict.score}/100${RESET}`,
);
console.log(`  ${DIM}${report.verdict.summary}${RESET}`);
console.log('');

console.log(`  ${BOLD}Categories${RESET}`);
for (const cat of report.categories) {
  const measured = cat.checksRun > 0;
  const val = measured ? String(cat.score).padStart(3) : '  —';
  console.log(`  ${cat.category.padEnd(15)} ${measured ? bar(cat.score) : '░'.repeat(20)} ${val}`);
}
console.log('');

const risks = report.topRisks.filter((s) => s.weight > 0);
if (risks.length > 0) {
  console.log(`  ${BOLD}Top risks${RESET}`);
  for (const s of risks) {
    console.log(`  ${RED}+${s.weight}${RESET} ${s.title}`);
    console.log(`      ${DIM}${s.summary}${RESET}`);
  }
  console.log('');
}

const good = report.highlights.filter((s) => s.weight < 0);
if (good.length > 0) {
  console.log(`  ${BOLD}Positive signals${RESET}`);
  for (const s of good) {
    console.log(`  ${GREEN}${s.weight}${RESET} ${s.title}`);
  }
  console.log('');
}

const ran = report.checks.filter((ch) => ch.status !== 'skipped').length;
const skipped = report.checks.filter((ch) => ch.status === 'skipped');
console.log(
  `  ${DIM}${ran} of ${report.checks.length} checks ran · ${report.durationMs}ms · engine v${report.meta.engineVersion}${RESET}`,
);
if (skipped.length > 0 && flags.has('--all')) {
  console.log(`  ${DIM}skipped: ${skipped.map((s) => s.id).join(', ')}${RESET}`);
}
console.log('');

process.exit(report.verdict.band === 'danger' ? 1 : 0);
