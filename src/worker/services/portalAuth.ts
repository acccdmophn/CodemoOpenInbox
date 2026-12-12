import type { D1Database } from '@cloudflare/workers-types';
import { unauthorized } from '../lib/errors';

// One assertion ID can be consumed only once across all Worker isolates.
export async function consumePortalJti(db: D1Database, jti: string, expiresAt: number): Promise<void> {
  const now = Math.floor(Date.now() / 1000);
  await db.prepare('DELETE FROM portal_sso_jtis WHERE expires_at < ?').bind(now).run();
  const result = await db.prepare('INSERT OR IGNORE INTO portal_sso_jtis (jti, expires_at, consumed_at) VALUES (?, ?, ?)')
    .bind(jti, expiresAt, now).run();
  if (result.meta.changes !== 1) throw unauthorized('This Portal sign-in request has already been used. Return to the Portal and try again.', 'assertion_replayed');
}
