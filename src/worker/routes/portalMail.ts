// Scoped mail bridge for Portal embedded inbox (`openinbox:mail`).
// Every call requires a fresh single-use ES256 Portal assertion and enforces D1 mailbox membership.
import { Hono, type Context } from 'hono';
import { z } from 'zod';
import type { AppBindings, SessionUser } from '../types';
import {
  FOLDERS,
  MAX_PORTAL_ATTACHMENT_BYTES,
  SENT_MAIL_RETENTION_DAYS,
  UNSTARRED_MAIL_RETENTION_DAYS,
  type Folder,
} from '../../shared/constants';
import { composeSchema, sendSchema, threadActionSchema } from '../../shared/schemas';
import { all, first, placeholders, run } from '../db/db';
import { loadSettings } from '../db/settings';
import { parseJson } from '../lib/json';
import { fromBase64, isEncryptionKeyError, portalAssertionErrorMessage, toBase64, verifyPortalAssertion } from '../lib/crypto';
import { badRequest, forbidden, HttpError, notFound, unauthorized } from '../lib/errors';
import { body, intParam } from '../lib/validate';
import { accessibleMailboxes, assertMailbox, assertMessage, assertThread } from '../auth/access';
import { consumePortalJti } from '../services/portalAuth';
import { listEmailLogs, listSentEmailLogs, purgeExpiredRetention, type EmailLogDirection } from '../services/retention';
import { attachmentBytes, deleteDraft, saveDraft, sendDraft, sendLimitsSummary } from '../services/send';
import {
  applyThreadAction,
  getThread,
  listThreads,
  messageBody,
  searchThreads,
  unreadCounts,
  type ThreadAction,
} from '../services/threads';
import { withSenderLogos } from '../services/sender-logos';
import { r2Store } from '../storage';

export const portalMail = new Hono<AppBindings>();

const ACTION_CHUNK = 90;

const portalUploadSchema = z.object({
  filename: z.string().trim().min(1).max(200),
  contentType: z.string().trim().max(100).default('application/octet-stream'),
  base64: z.string().min(1).max(3_600_000),
});

async function mailAssertionUser(c: Context<AppBindings>): Promise<SessionUser> {
  const authorization = c.req.header('authorization') ?? '';
  const token = authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
  if (!token) throw unauthorized('A Portal mail assertion is required.');
  let assertion;
  try {
    assertion = await verifyPortalAssertion(c.env, token, 'openinbox:mail');
  } catch (err) {
    throw unauthorized(portalAssertionErrorMessage(err, 'mail'));
  }
  await consumePortalJti(c.env.DB, assertion.jti, assertion.exp);

  const row = await first<{
    id: number;
    email: string;
    name: string;
    role: 'owner' | 'admin' | 'member';
    status: string;
    auth_source: 'local' | 'portal';
    portal_user_id: string | null;
    must_change_password: number;
    totp_enabled: number;
    preferences: string;
  }>(
    c.env.DB,
    `SELECT id, email, name, role, status, auth_source, portal_user_id, must_change_password, totp_enabled, preferences
       FROM users
      WHERE portal_user_id = ? AND auth_source = 'portal'`,
    assertion.sub,
  );
  if (!row || row.status !== 'active' || row.email.toLowerCase() !== assertion.email.toLowerCase()) {
    throw forbidden('Your Portal inbox assignment is not active. Ask a Portal administrator to enable access.');
  }
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role,
    mustChangePassword: !!row.must_change_password,
    totpEnabled: !!row.totp_enabled,
    preferences: parseJson(row.preferences, {}),
    authSource: row.auth_source,
    portalUserId: row.portal_user_id,
  };
}

async function resolveMailboxScope(db: D1Database, user: SessionUser, param: string | undefined): Promise<number[]> {
  const access = await accessibleMailboxes(db, user);
  if (!param || param === 'all') return access.map((a) => a.mailboxId);
  const mailboxId = Number(param);
  if (!access.some((a) => a.mailboxId === mailboxId)) throw notFound('Mailbox not found.');
  return [mailboxId];
}

portalMail.get('/mailboxes', async (c) => {
  const user = await mailAssertionUser(c);
  const access = await accessibleMailboxes(c.env.DB, user);
  if (!access.length) return c.json([]);
  const ids = access.map((a) => a.mailboxId);
  const [boxes, addresses, unread] = await Promise.all([
    all<{ id: number; address: string; display_name: string; kind: string; signature: string; state: number }>(
      c.env.DB,
      `SELECT id, address, display_name, kind, signature, state FROM mailboxes WHERE id IN (${placeholders(ids.length)}) ORDER BY address`,
      ...ids,
    ),
    all<{ id: number; address: string; mailbox_id: number; is_primary: number; display_name: string | null }>(
      c.env.DB,
      `SELECT id, address, mailbox_id, is_primary, display_name FROM addresses WHERE mailbox_id IN (${placeholders(ids.length)}) ORDER BY is_primary DESC, address`,
      ...ids,
    ),
    unreadCounts(c.env.DB, ids),
  ]);
  return c.json(
    boxes.map((b) => ({
      id: b.id,
      address: b.address,
      displayName: b.display_name,
      kind: b.kind,
      canSend: access.find((a) => a.mailboxId === b.id)?.canSend ?? false,
      signature: b.signature,
      state: b.state,
      addresses: addresses
        .filter((a) => a.mailbox_id === b.id)
        .map((a) => ({ id: a.id, address: a.address, isPrimary: !!a.is_primary, displayName: a.display_name })),
      unread: unread[b.id] ?? {},
    })),
  );
});

portalMail.get('/threads', async (c) => {
  const user = await mailAssertionUser(c);
  try {
    c.executionCtx.waitUntil(purgeExpiredRetention(c.env, 10).catch(() => undefined));
  } catch {
    // executionCtx unavailable in isolated test contexts
  }
  const mailboxIds = await resolveMailboxScope(c.env.DB, user, c.req.query('mailbox'));
  const view = (c.req.query('view') ?? 'inbox') as Folder;
  if (!(FOLDERS as readonly string[]).includes(view)) throw badRequest('Unknown folder view.');
  return c.json(
    await listThreads(c.env.DB, {
      mailboxIds,
      view,
      userId: user.id,
      cursor: c.req.query('cursor'),
    }),
  );
});

portalMail.get('/logs', async (c) => {
  const user = await mailAssertionUser(c);
  const mailboxIds = await resolveMailboxScope(c.env.DB, user, c.req.query('mailbox'));
  const dirParam = c.req.query('direction');
  const direction: EmailLogDirection =
    dirParam === 'sent' || dirParam === 'received' || dirParam === 'all' ? dirParam : 'all';
  const q = c.req.query('q') ?? '';
  const result = await listEmailLogs(c.env.DB, mailboxIds, { direction, q });
  return c.json({
    retentionDays: {
      sent: SENT_MAIL_RETENTION_DAYS,
      received: UNSTARRED_MAIL_RETENTION_DAYS,
    },
    ...result,
  });
});

portalMail.get('/sent-logs', async (c) => {
  const user = await mailAssertionUser(c);
  const mailboxIds = await resolveMailboxScope(c.env.DB, user, c.req.query('mailbox'));
  const q = c.req.query('q') ?? '';
  const logs = await listSentEmailLogs(c.env.DB, mailboxIds, { q });
  return c.json({ retentionDays: SENT_MAIL_RETENTION_DAYS, logs });
});

portalMail.get('/send-limits', async (c) => {
  const user = await mailAssertionUser(c);
  return c.json(await sendLimitsSummary(c.env, user));
});

portalMail.get('/search', async (c) => {
  const user = await mailAssertionUser(c);
  const mailboxIds = await resolveMailboxScope(c.env.DB, user, c.req.query('mailbox'));
  const q = (c.req.query('q') ?? '').trim();
  if (!q) return c.json({ threads: [] });
  return c.json({ threads: await searchThreads(c.env.DB, mailboxIds, q) });
});

portalMail.get('/threads/:id', async (c) => {
  const user = await mailAssertionUser(c);
  const t = await assertThread(c.env.DB, user, intParam(c, 'id'));
  const data = await getThread(c.env.DB, t.threadId);
  if (c.get('settings').senderLogos === 'on') await withSenderLogos(c.env.DB, data.messages);
  return c.json({ ...data, canSend: t.canSend });
});

portalMail.get('/messages/:id/body', async (c) => {
  const user = await mailAssertionUser(c);
  const m = await assertMessage(c.env.DB, user, intParam(c, 'id'));
  return c.json(await messageBody(c.env.DB, m.messageId));
});

portalMail.get('/attachments/:id', async (c) => {
  const user = await mailAssertionUser(c);
  const att = await first<{ id: number; message_id: number; filename: string; content_type: string; stored: number }>(
    c.env.DB,
    'SELECT id, message_id, filename, content_type, stored FROM attachments WHERE id = ?',
    intParam(c, 'id'),
  );
  if (!att) throw notFound('Attachment not found.');
  await assertMessage(c.env.DB, user, att.message_id);
  if (!att.stored) {
    throw new HttpError(404, 'not_stored', 'This attachment was not stored. Enable R2 attachments to keep files.');
  }
  const bytes = await attachmentBytes(c.env, await loadSettings(c.env.DB), att.id);
  if (!bytes) throw notFound('The attachment data is no longer available.');
  return c.json({
    filename: att.filename || 'attachment',
    contentType: att.content_type || 'application/octet-stream',
    base64: toBase64(bytes),
  });
});

portalMail.post('/threads/actions', async (c) => {
  const user = await mailAssertionUser(c);
  const input = await body(c, threadActionSchema);
  const threads: { id: number; mailboxId: number }[] = [];
  for (let i = 0; i < input.threadIds.length; i += ACTION_CHUNK) {
    const ids = input.threadIds.slice(i, i + ACTION_CHUNK);
    const rows = await all<{ id: number; mailbox_id: number }>(
      c.env.DB,
      `SELECT t.id, t.mailbox_id FROM threads t JOIN mailbox_members mm ON mm.mailbox_id = t.mailbox_id AND mm.user_id = ? WHERE t.id IN (${placeholders(ids.length)})`,
      user.id,
      ...ids,
    );
    threads.push(...rows.map((r) => ({ id: r.id, mailboxId: r.mailbox_id })));
  }
  const settings = await loadSettings(c.env.DB);
  for (let i = 0; i < threads.length; i += ACTION_CHUNK) {
    await applyThreadAction(c.env, settings, threads.slice(i, i + ACTION_CHUNK), input.action as ThreadAction, {
      labelId: input.labelId,
      until: input.until,
      userId: input.userId,
    });
  }
  return c.json({ ok: true, count: threads.length });
});

portalMail.post('/drafts', async (c) => {
  const user = await mailAssertionUser(c);
  const input = await body(c, composeSchema);
  await assertMailbox(c.env.DB, user, input.mailboxId, true);
  return c.json(await saveDraft(c.env, user, input));
});

portalMail.put('/drafts/:id', async (c) => {
  const user = await mailAssertionUser(c);
  const input = await body(c, composeSchema);
  await assertMailbox(c.env.DB, user, input.mailboxId, true);
  return c.json(await saveDraft(c.env, user, input, intParam(c, 'id')));
});

portalMail.delete('/drafts/:id', async (c) => {
  const user = await mailAssertionUser(c);
  await deleteDraft(c.env, user, intParam(c, 'id'));
  return c.json({ ok: true });
});

portalMail.post('/drafts/:id/send', async (c) => {
  const user = await mailAssertionUser(c);
  const { sendAt } = await body(c, sendSchema);
  return c.json(await sendDraft(c.env, user, intParam(c, 'id'), sendAt));
});

portalMail.post('/uploads', async (c) => {
  const user = await mailAssertionUser(c);
  const settings = await loadSettings(c.env.DB);
  let store = null;
  if (settings.storageMode === 'r2') {
    try {
      store = await r2Store(c.env, settings);
    } catch (err) {
      if (isEncryptionKeyError(err)) {
        throw new HttpError(409, 'encryption_key_mismatch', 'Stored R2 credentials cannot be decrypted with the current ENCRYPTION_KEY. Replace R2 keys or switch to Text-only in OpenInbox controls -> Settings.');
      }
      throw err;
    }
  }
  if (!store) {
    throw new HttpError(409, 'attachments_disabled', 'Attachments are off. Enable R2 attachments in OpenInbox settings.');
  }
  const input = await body(c, portalUploadSchema);
  const cleanB64 = input.base64.includes(',') ? input.base64.slice(input.base64.indexOf(',') + 1) : input.base64;
  let bytes: Uint8Array;
  try {
    bytes = fromBase64(cleanB64);
  } catch {
    throw badRequest('Invalid attachment encoding.');
  }
  if (!bytes.byteLength) throw badRequest('Attachment file is empty.');
  if (bytes.byteLength > MAX_PORTAL_ATTACHMENT_BYTES) {
    throw badRequest('Attachments via Portal are capped at 2.5 MB per file so uploads fit reliably.');
  }
  const filename = input.filename.replace(/[\r\n"\\/]/g, '_').slice(0, 200) || 'attachment';
  const contentType = input.contentType.split(';')[0].trim().slice(0, 100) || 'application/octet-stream';
  const id = crypto.randomUUID();
  const key = `uploads/${id}`;
  await store.put(key, bytes, contentType);
  await run(
    c.env.DB,
    'INSERT INTO uploads (id, user_id, storage_key, filename, content_type, size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    id,
    user.id,
    key,
    filename,
    contentType,
    bytes.byteLength,
    Date.now(),
  );
  return c.json({ id, filename, contentType, size: bytes.byteLength });
});

portalMail.delete('/uploads/:id', async (c) => {
  const user = await mailAssertionUser(c);
  const uploadId = c.req.param('id');
  const u = await first<{ storage_key: string }>(
    c.env.DB,
    'SELECT storage_key FROM uploads WHERE id = ? AND user_id = ?',
    uploadId,
    user.id,
  );
  if (!u) throw notFound('Uploaded attachment not found.');
  const settings = await loadSettings(c.env.DB);
  await (await r2Store(c.env, settings))?.delete([u.storage_key]).catch(() => undefined);
  await run(c.env.DB, 'DELETE FROM uploads WHERE id = ?', uploadId);
  return c.json({ ok: true });
});

