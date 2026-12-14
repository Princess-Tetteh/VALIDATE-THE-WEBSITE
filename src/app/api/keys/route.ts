import { NextResponse } from 'next/server';
import { INTEL_PROVIDERS } from '@/lib/intel';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * Which intelligence providers are configured on this deployment.
 * NEVER returns key values — only booleans and the env var names to set.
 */
export async function GET() {
  return NextResponse.json({
    ok: true,
    providers: INTEL_PROVIDERS.map((p) => ({
      id: p.id,
      name: p.name,
      description: p.description,
      envKeys: p.envKeys,
      docsUrl: p.docsUrl,
      configured: p.isConfigured(),
      keyless: p.envKeys.length === 0,
    })),
    optional: {
      database: Boolean(process.env.DATABASE_URL?.trim()),
      redisRateLimit: Boolean(process.env.UPSTASH_REDIS_REST_URL?.trim()),
    },
  });
}
