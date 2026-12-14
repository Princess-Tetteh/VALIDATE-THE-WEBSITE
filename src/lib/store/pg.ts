import type { Report } from '@/lib/types';
import { redactUrl } from '@/lib/util/redact';

/**
 * Optional Postgres persistence (Neon, Supabase, Vercel Postgres).
 *
 * Enabled by setting DATABASE_URL. Without it, Verdikt is fully stateless —
 * reports still work, they just are not kept.
 */

interface PgPool {
  query: (text: string, params?: unknown[]) => Promise<{ rows: unknown[] }>;
  end: () => Promise<void>;
}

interface PgModule {
  Pool: new (config: {
    connectionString: string;
    max?: number;
    ssl?: boolean | { rejectUnauthorized: boolean };
  }) => PgPool;
}

let poolPromise: Promise<PgPool | null> | null = null;
let schemaReady: Promise<void> | null = null;

function isConfigured(): boolean {
  return Boolean(process.env.DATABASE_URL && process.env.DATABASE_URL.trim());
}

async function getPool(): Promise<PgPool | null> {
  if (!isConfigured()) return null;
  if (!poolPromise) {
    poolPromise = (async () => {
      try {
        const mod = (await import('pg')) as unknown as { default?: PgModule } & PgModule;
        const PoolCtor = mod.default?.Pool ?? mod.Pool;
        const url = process.env.DATABASE_URL!.trim();
        const needsSsl = !/localhost|127\.0\.0\.1/.test(url);
        return new PoolCtor({
          connectionString: url,
          max: 3,
          ssl: needsSsl ? { rejectUnauthorized: false } : false,
        });
      } catch {
        return null;
      }
    })();
  }
  return poolPromise;
}

async function ensureSchema(pool: PgPool): Promise<void> {
  if (!schemaReady) {
    schemaReady = (async () => {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS scans (
          id            TEXT PRIMARY KEY,
          target        TEXT NOT NULL,
          hostname      TEXT NOT NULL,
          registrable   TEXT,
          score         INTEGER NOT NULL,
          grade         TEXT NOT NULL,
          label         TEXT NOT NULL,
          verdict_band  TEXT NOT NULL,
          risk_count    INTEGER NOT NULL DEFAULT 0,
          report        JSONB NOT NULL,
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
        );
      `);
      await pool.query(
        `CREATE INDEX IF NOT EXISTS scans_hostname_idx ON scans (hostname, created_at DESC);`,
      );
      await pool.query(`CREATE INDEX IF NOT EXISTS scans_created_idx ON scans (created_at DESC);`);
    })();
  }
  return schemaReady;
}

export interface ScanRow {
  id: string;
  target: string;
  hostname: string;
  registrable: string | null;
  score: number;
  grade: string;
  label: string;
  verdict_band: string;
  risk_count: number;
  created_at: string;
}

export async function isPersistenceEnabled(): Promise<boolean> {
  const pool = await getPool();
  return Boolean(pool);
}

export async function saveReport(report: Report): Promise<boolean> {
  const pool = await getPool();
  if (!pool) return false;
  try {
    await ensureSchema(pool);
    const hostname = new URL(report.target).hostname;
    const registrable =
      report.categories.length >= 0
        ? ((report.intel.details?.registrableDomain as string | undefined) ?? null)
        : null;
    await pool.query(
      `INSERT INTO scans (id, target, hostname, registrable, score, grade, label, verdict_band, risk_count, report, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
       ON CONFLICT (id) DO NOTHING`,
      [
        report.id,
        redactUrl(report.target),
        hostname,
        registrable,
        report.verdict.score,
        report.verdict.grade,
        report.verdict.label,
        report.verdict.band,
        report.topRisks.length,
        JSON.stringify(report),
        report.createdAt,
      ],
    );
    return true;
  } catch (error) {
    console.error('[store] saveReport failed:', (error as Error).message);
    return false;
  }
}

export async function getReport(id: string): Promise<Report | null> {
  const pool = await getPool();
  if (!pool) return null;
  try {
    await ensureSchema(pool);
    const res = await pool.query(`SELECT report FROM scans WHERE id = $1 LIMIT 1`, [id]);
    const row = res.rows[0] as { report?: Report } | undefined;
    return row?.report ?? null;
  } catch (error) {
    console.error('[store] getReport failed:', (error as Error).message);
    return null;
  }
}

export async function recentScans(limit = 12): Promise<ScanRow[]> {
  const pool = await getPool();
  if (!pool) return [];
  try {
    await ensureSchema(pool);
    const res = await pool.query(
      `SELECT id, target, hostname, registrable, score, grade, label, verdict_band, risk_count, created_at
       FROM scans ORDER BY created_at DESC LIMIT $1`,
      [Math.min(50, Math.max(1, limit))],
    );
    return res.rows as ScanRow[];
  } catch (error) {
    console.error('[store] recentScans failed:', (error as Error).message);
    return [];
  }
}

export async function scansForHostname(hostname: string, limit = 10): Promise<ScanRow[]> {
  const pool = await getPool();
  if (!pool) return [];
  try {
    await ensureSchema(pool);
    const res = await pool.query(
      `SELECT id, target, hostname, registrable, score, grade, label, verdict_band, risk_count, created_at
       FROM scans WHERE hostname = $1 ORDER BY created_at DESC LIMIT $2`,
      [hostname, Math.min(50, Math.max(1, limit))],
    );
    return res.rows as ScanRow[];
  } catch {
    return [];
  }
}

export async function stats(): Promise<{
  total: number;
  byGrade: Record<string, number>;
  averageScore: number | null;
}> {
  const pool = await getPool();
  if (!pool) return { total: 0, byGrade: {}, averageScore: null };
  try {
    await ensureSchema(pool);
    const totals = await pool.query(
      `SELECT COUNT(*)::int AS total, AVG(score)::float AS avg FROM scans`,
    );
    const grades = await pool.query(
      `SELECT grade, COUNT(*)::int AS count FROM scans GROUP BY grade`,
    );
    const totalRow = totals.rows[0] as { total?: number; avg?: number } | undefined;
    const byGrade: Record<string, number> = {};
    for (const row of grades.rows as { grade: string; count: number }[]) {
      byGrade[row.grade] = row.count;
    }
    return { total: totalRow?.total ?? 0, byGrade, averageScore: totalRow?.avg ?? null };
  } catch {
    return { total: 0, byGrade: {}, averageScore: null };
  }
}
