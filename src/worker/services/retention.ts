// Daily maintenance, in small batches so each cron run stays within the free CPU limit.
import type { Env } from '../env';
import { SENT_MAIL_RETENTION_DAYS, UNSTARRED_MAIL_RETENTION_DAYS } from '../../shared/constants';
import { loadSettings, type AppSettings } from '../db/settings';
import { all, placeholders, run } from '../db/db';
import { newId } from '../lib/ids';
import { parseJson } from '../lib/json';
import { DAY } from '../lib/time';
import type { Address } from '../mail/address';
import { storeFor } from '../storage';
import { deleteBlobs } from './threads';
import { bumpState } from './mailboxes';
import { SENDER_LOGO_WINDOW } from './sender-logos';

export interface SentEmailLogEntry {
  id: number;
  mailboxId: number;
  mailboxAddress: string;
  threadId: number | null;
  messageId: number | null;
  title: string;
  fromAddr: string;
  to: Address[];
  cc: Address[];
  sentAt: number;
  purgedAt: number | null;
  retentionDays: number;
  status: 'active' | 'auto_deleted' | 'deleted';
  starred: boolean;
}

/**
 * Ensures every outgoing sent message in `threadIds` is preserved by subject/title in `sent_email_logs`
 * before the heavy thread, message body, and attachment records are deleted.
 */
export async function archiveSentTitlesBeforeDelete(
  db: D1Database,
  threadIds: number[],
  status: 'auto_deleted' | 'deleted',
  now = Date.now(),
): Promise<void> {
  if (!threadIds.length) return;
  const sentRows = await all<{
    id: number;
    mailbox_id: number;
    thread_id: number;
    subject: string;
    from_addr: string;
    to_addrs: string;
    cc_addrs: string;
    sent_at: number;
  }>(
    db,
    `SELECT id, mailbox_id, thread_id, subject, from_addr, to_addrs, cc_addrs, sent_at
       FROM messages
      WHERE thread_id IN (${placeholders(threadIds.length)})
        AND direction = 'out'
        AND status IN ('sent', 'delivered')`,
    ...threadIds,
  );
  if (!sentRows.length) return;

  const stmts: D1PreparedStatement[] = sentRows.map((row) => {
    const title = (row.subject ?? '').replace(/[\r\n]+/g, ' ').trim() || '(No subject)';
    return db
      .prepare(
        `INSERT INTO sent_email_logs (id, mailbox_id, thread_id, message_id, title, from_addr, to_addrs, cc_addrs, sent_at, purged_at, retention_days, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (message_id) DO UPDATE SET
           title = CASE WHEN trim(excluded.title) != '' THEN excluded.title ELSE sent_email_logs.title END,
           purged_at = COALESCE(sent_email_logs.purged_at, excluded.purged_at),
           status = CASE WHEN sent_email_logs.status = 'deleted' AND excluded.status = 'auto_deleted' THEN 'deleted' ELSE excluded.status END`,
      )
      .bind(
        newId(),
        row.mailbox_id,
        row.thread_id,
        row.id,
        title,
        row.from_addr,
        row.to_addrs,
        row.cc_addrs,
        row.sent_at,
        now,
        SENT_MAIL_RETENTION_DAYS,
        status,
        now,
      );
  });
  await db.batch(stmts);
}

async function deleteThreadsWithBlobs(
  env: Env,
  settings: AppSettings,
  rows: Array<{ id: number; mailbox_id: number }>,
  archiveStatus: 'auto_deleted' | 'deleted',
  now: number,
): Promise<number> {
  if (!rows.length) return 0;
  const ids = rows.map((r) => r.id);
  await archiveSentTitlesBeforeDelete(env.DB, ids, archiveStatus, now);
  const [raws, uploads] = await Promise.all([
    all<{ raw_key: string; raw_store: 'd1' | 'r2' }>(
      env.DB,
      `SELECT raw_key, raw_store FROM messages WHERE thread_id IN (${placeholders(ids.length)}) AND raw_key IS NOT NULL`,
      ...ids,
    ),
    all<{ upload_key: string }>(
      env.DB,
      `SELECT a.upload_key FROM attachments a JOIN messages m ON m.id = a.message_id
        WHERE m.thread_id IN (${placeholders(ids.length)}) AND a.upload_key LIKE 'uploads/%'`,
      ...ids,
    ),
  ]);
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM threads WHERE id IN (${placeholders(ids.length)})`).bind(...ids),
    ...[...new Set(rows.map((r) => r.mailbox_id))].map((m) => bumpState(env.DB, m)),
  ]);
  await deleteBlobs(env, settings, raws, uploads.map((u) => u.upload_key));
  return rows.length;
}

export async function purgeOldTrash(env: Env, batch = 40): Promise<number> {
  const settings = await loadSettings(env.DB);
  const now = Date.now();
  const rows = await all<{ id: number; mailbox_id: number }>(
    env.DB,
    `SELECT id, mailbox_id FROM threads WHERE (folder = 'trash' AND updated_at < ?) OR (folder = 'spam' AND updated_at < ?) LIMIT ?`,
    now - settings.trashRetentionDays * DAY,
    now - settings.spamRetentionDays * DAY,
    batch,
  );
  return deleteThreadsWithBlobs(env, settings, rows, 'auto_deleted', now);
}

/**
 * Enforces inbox retention:
 * - Unstarred received threads auto-delete after 16 days.
 * - Unstarred sent threads auto-delete after 30 days, while preserving their subject/title and
 *   routing record permanently in `sent_email_logs`.
 */
export async function purgeExpiredRetention(env: Env, batch = 40, now = Date.now()): Promise<{ unstarredDeleted: number; sentDeleted: number }> {
  const settings = await loadSettings(env.DB);
  const nonSentCutoff = now - UNSTARRED_MAIL_RETENTION_DAYS * DAY;
  const sentCutoff = now - SENT_MAIL_RETENTION_DAYS * DAY;

  const nonSentExpired = await all<{ id: number; mailbox_id: number }>(
    env.DB,
    `SELECT id, mailbox_id FROM threads
      WHERE starred = 0
        AND last_sent_at IS NULL
        AND folder NOT IN ('spam', 'trash')
        AND COALESCE(NULLIF(last_message_at, 0), updated_at) < ?
      LIMIT ?`,
    nonSentCutoff,
    batch,
  );
  const unstarredDeleted = await deleteThreadsWithBlobs(env, settings, nonSentExpired, 'auto_deleted', now);

  const sentExpired = await all<{ id: number; mailbox_id: number }>(
    env.DB,
    `SELECT id, mailbox_id FROM threads
      WHERE starred = 0
        AND last_sent_at IS NOT NULL
        AND last_sent_at < ?
      LIMIT ?`,
    sentCutoff,
    batch,
  );
  const sentDeleted = await deleteThreadsWithBlobs(env, settings, sentExpired, 'auto_deleted', now);

  return { unstarredDeleted, sentDeleted };
}

export async function listSentEmailLogs(
  db: D1Database,
  mailboxIds: number[],
  opts: { q?: string; limit?: number } = {},
): Promise<SentEmailLogEntry[]> {
  if (!mailboxIds.length) return [];
  const limit = Math.min(Math.max(opts.limit ?? 120, 1), 200);
  const term = opts.q?.trim() ? `%${opts.q.trim()}%` : null;
  const rows = await all<{
    id: number;
    mailbox_id: number;
    mailbox_address: string;
    thread_id: number | null;
    message_id: number | null;
    title: string;
    from_addr: string;
    to_addrs: string;
    cc_addrs: string;
    sent_at: number;
    purged_at: number | null;
    retention_days: number;
    status: 'active' | 'auto_deleted' | 'deleted';
    starred: number | null;
  }>(
    db,
    `SELECT l.id, l.mailbox_id, m.address AS mailbox_address, l.thread_id, l.message_id,
            l.title, l.from_addr, l.to_addrs, l.cc_addrs, l.sent_at, l.purged_at, l.retention_days,
            l.status, t.starred
       FROM sent_email_logs l
       JOIN mailboxes m ON m.id = l.mailbox_id
  LEFT JOIN threads t ON t.id = l.thread_id
      WHERE l.mailbox_id IN (${placeholders(mailboxIds.length)})
        ${term ? 'AND (l.title LIKE ? OR l.from_addr LIKE ? OR l.to_addrs LIKE ?)' : ''}
      ORDER BY l.sent_at DESC
      LIMIT ?`,
    ...mailboxIds,
    ...(term ? [term, term, term] : []),
    limit,
  );

  // Also include historical sent messages created before `sent_email_logs` existed so nothing is missed.
  const trackedMessageIds = new Set(rows.map((r) => r.message_id).filter((x): x is number => x !== null));
  const historical = await all<{
    id: number;
    mailbox_id: number;
    mailbox_address: string;
    thread_id: number;
    subject: string;
    from_addr: string;
    to_addrs: string;
    cc_addrs: string;
    sent_at: number;
    starred: number;
  }>(
    db,
    `SELECT msg.id, msg.mailbox_id, m.address AS mailbox_address, msg.thread_id,
            msg.subject, msg.from_addr, msg.to_addrs, msg.cc_addrs, msg.sent_at, t.starred
       FROM messages msg
       JOIN mailboxes m ON m.id = msg.mailbox_id
       JOIN threads t ON t.id = msg.thread_id
      WHERE msg.mailbox_id IN (${placeholders(mailboxIds.length)})
        AND msg.direction = 'out'
        AND msg.status IN ('sent', 'delivered')
        ${term ? 'AND (msg.subject LIKE ? OR msg.from_addr LIKE ? OR msg.to_addrs LIKE ?)' : ''}
      ORDER BY msg.sent_at DESC
      LIMIT ?`,
    ...mailboxIds,
    ...(term ? [term, term, term] : []),
    limit,
  );

  const mapped: SentEmailLogEntry[] = rows.map((r) => ({
    id: r.id,
    mailboxId: r.mailbox_id,
    mailboxAddress: r.mailbox_address,
    threadId: r.thread_id,
    messageId: r.message_id,
    title: r.title,
    fromAddr: r.from_addr,
    to: parseJson<Address[]>(r.to_addrs, []),
    cc: parseJson<Address[]>(r.cc_addrs, []),
    sentAt: r.sent_at,
    purgedAt: r.purged_at,
    retentionDays: r.retention_days,
    status: r.status,
    starred: !!r.starred,
  }));

  for (const h of historical) {
    if (trackedMessageIds.has(h.id)) continue;
    mapped.push({
      id: -h.id,
      mailboxId: h.mailbox_id,
      mailboxAddress: h.mailbox_address,
      threadId: h.thread_id,
      messageId: h.id,
      title: (h.subject ?? '').replace(/[\r\n]+/g, ' ').trim() || '(No subject)',
      fromAddr: h.from_addr,
      to: parseJson<Address[]>(h.to_addrs, []),
      cc: parseJson<Address[]>(h.cc_addrs, []),
      sentAt: h.sent_at,
      purgedAt: null,
      retentionDays: SENT_MAIL_RETENTION_DAYS,
      status: 'active',
      starred: !!h.starred,
    });
  }

  mapped.sort((a, b) => b.sentAt - a.sentAt);
  return mapped.slice(0, limit);
}

export async function cleanup(env: Env): Promise<void> {
  const now = Date.now();
  const db = env.DB;
  await db.batch([
    db.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(now),
    db.prepare('DELETE FROM auth_attempts WHERE window_start < ?').bind(now - DAY),
    db.prepare('DELETE FROM known_logins WHERE last_at < ?').bind(now - 365 * DAY),
    db.prepare('DELETE FROM cache WHERE expires_at < ?').bind(now),
    db.prepare('DELETE FROM inbound_log WHERE received_at < ?').bind(now - 30 * DAY),
    db.prepare('DELETE FROM audit_log WHERE created_at < ?').bind(now - 365 * DAY),
    db.prepare('DELETE FROM autoreply_log WHERE sent_at < ?').bind(now - 30 * DAY),
    db.prepare('DELETE FROM sender_logo_cache WHERE seen_at < ?').bind(now - SENDER_LOGO_WINDOW),
    db.prepare("DELETE FROM quota_usage WHERE day < ?").bind(new Date(now - 100 * DAY).toISOString().slice(0, 10)),
    db.prepare("DELETE FROM daily_stats WHERE day < ?").bind(new Date(now - 400 * DAY).toISOString().slice(0, 10)),
  ]);
  // Uploads never attached to a message.
  const orphans = await all<{ id: string; storage_key: string }>(db, 'SELECT id, storage_key FROM uploads WHERE created_at < ? LIMIT 50', now - DAY);
  if (orphans.length) {
    const settings = await loadSettings(db);
    await (await storeFor(env, settings, 'r2'))?.delete(orphans.map((o) => o.storage_key)).catch(() => undefined);
    await run(db, `DELETE FROM uploads WHERE id IN (${placeholders(orphans.length)})`, ...orphans.map((o) => o.id));
  }
}
