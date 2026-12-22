// Narrow API for Portal-issued assertions. The mail application keeps its normal cookie session;
// this router only exchanges launch assertions and applies administrator-approved provisioning.
import { Hono, type Context } from 'hono';
import { z } from 'zod';
import type { AppBindings } from '../types';
import { body } from '../lib/validate';
import { conflict, forbidden, HttpError, notFound, unauthorized } from '../lib/errors';
import { verifyPortalAssertion, randomToken, fromBase64Url, toBase64Url } from '../lib/crypto';
import { first } from '../db/db';
import { hashPassword } from '../lib/password';
import { newId } from '../lib/ids';
import { auditStmt } from '../services/audit';
import { clientIp } from '../auth/middleware';
import { consumePortalJti } from '../services/portalAuth';
import { PROVIDER_INFO } from '../../shared/constants';
import { addDomainSchema, aliasSchema, appDomainSchema, blockSchema, createMailboxSchema, destinationSchema, domainPatchSchema, logoUrlSchema, providerPatchSchema, providerSchema, r2Schema, senderLogoSchema, settingsSchema, setupTokenSchema, updateMailboxSchema } from '../../shared/schemas';
import { connectProvider, deleteProvider, listProviders, testProvider, updateProvider, setupSendingDomain, checkSendingDomain } from '../services/providers';
import { loadSettings, saveSettings, type AppSettings } from '../db/settings';
import { all, run } from '../db/db';
import { addAlias, getMailbox, listMailboxesAdmin, createMailbox, deleteMailbox, mailboxSettings, removeAlias, updateMailbox } from '../services/mailboxes';
import { attachAppDomain, checkDomainHealth, createDomain, deleteDomain, domainStatePayload, getDomain, inspectZone, requireCf, requireWorker, resetDomainSteps, runDomainStep, type DomainRow, type StepId } from '../services/domains';
import { Cloudflare, cfFromEnv, DEFAULT_CF_API } from '../cloudflare/client';
import { checkPermissions, listZones, verifyToken, zoneAccess } from '../cloudflare/token';
import { createDestination, deleteDestination, listDestinations } from '../cloudflare/email-routing';
import { detectWorker } from '../cloudflare/workers';
import { encrypt, encryptJson } from '../lib/crypto';
import { R2S3Store, type R2Config } from '../storage/r2';
import { cloudflareUsage, growthEstimate, storageSummary } from '../services/usage';
import { badRequest, errorMessage } from '../lib/errors';
import { deleteBlobs } from '../services/threads';
import { noteRecentSenders, withSenderLogos } from '../services/sender-logos';
import { overview } from '../services/overview';
import { parseJson } from '../lib/json';
import { enforceDmarc, fetchLogo, getSenderLogo, removeSenderLogo, setSenderLogo } from '../services/bimi';
import { listSuppressions, removeSuppression } from '../services/webhooks';
import { composeSchema, sendSchema, threadActionSchema } from '../../shared/schemas';
import { FOLDERS, type Folder } from '../../shared/constants';
import { accessibleMailboxes, assertMailbox, assertMessage, assertThread } from '../auth/access';
import { applyThreadAction, getThread, listThreads, messageBody, searchThreads, unreadCounts, type ThreadAction } from '../services/threads';
import { attachmentBytes, deleteDraft, retryMessage, saveDraft, sendDraft } from '../services/send';
import { purgeUnstarredPortalThreads } from '../services/retention';
import { r2Store } from '../storage';
import type { SessionUser } from '../types';
import { forwardDestinations } from '../services/forwarding';

export const portal = new Hono<AppBindings>();

function intId(c: Context<AppBindings>, name: string): number {
  const value = Number(c.req.param(name));
  if (!Number.isSafeInteger(value) || value < 1) throw new HttpError(400, 'invalid_id', `Invalid ${name}.`);
  return value;
}

const mailboxesSchema = z.object({
  portalUserId: z.string().uuid(),
  email: z.string().trim().email().max(320),
  name: z.string().trim().min(1).max(120),
  enabled: z.boolean(),
  mailboxAddresses: z.array(z.string().trim().email().max(320)).max(20),
});
const restoreSchema = z.object({
  email: z.string().trim().email().max(320),
  name: z.string().trim().min(1).max(120),
  mailboxAddresses: z.array(z.string().trim().email().max(320)).min(1).max(20),
});

portal.post('/logout', async (c) => {
  const authorization = c.req.header('authorization') ?? '';
  const token = authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
  if (!token) throw unauthorized('A Portal logout assertion is required.');
  let assertion;
  try {
    assertion = await verifyPortalAssertion(c.env, token, 'openinbox:logout');
  } catch {
    throw unauthorized('The Portal logout assertion is expired or invalid.');
  }
  await consumePortalJti(c.env.DB, assertion.jti, assertion.exp);
  const user = await first<{ id: number; auth_source: string }>(c.env.DB, 'SELECT id, auth_source FROM users WHERE portal_user_id = ?', assertion.sub);
  if (user?.auth_source === 'portal') {
    await c.env.DB.batch([
      c.env.DB.prepare("UPDATE users SET status = 'disabled' WHERE id = ? AND auth_source = 'portal'").bind(user.id),
      c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id),
      c.env.DB.prepare('DELETE FROM mailbox_members WHERE user_id = ?').bind(user.id),
      auditStmt(c.env.DB, { action: 'auth.portal_logout', target: assertion.sub, ip: clientIp(c) }),
    ]);
  }
  return c.json({ ok: true });
});

// Restore only the signed-in Portal user's previous grants after a coordinated logout. The Portal
// signs the address list from its admin-managed assignment row; this scope cannot target another
// account or create a new D1 user.
portal.put('/restore', async (c) => {
  const authorization = c.req.header('authorization') ?? '';
  const token = authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
  if (!token) throw unauthorized('A Portal restore assertion is required.');
  let assertion;
  try {
    assertion = await verifyPortalAssertion(c.env, token, 'openinbox:restore');
  } catch {
    throw unauthorized('The Portal restore assertion is expired or invalid.');
  }
  await consumePortalJti(c.env.DB, assertion.jti, assertion.exp);
  const input = await body(c, restoreSchema);
  if (input.email.toLowerCase() !== assertion.email.toLowerCase() || input.name !== assertion.name) {
    throw forbidden('The restore request does not match the signed Portal identity.');
  }
  const user = await first<{ id: number; auth_source: string }>(c.env.DB, 'SELECT id, auth_source FROM users WHERE portal_user_id = ?', assertion.sub);
  if (!user || user.auth_source !== 'portal') throw forbidden('This account has not been provisioned by the Portal.');
  const addresses = [...new Set(input.mailboxAddresses.map((address) => address.toLowerCase()))];
  if (addresses.length !== input.mailboxAddresses.length) throw new HttpError(400, 'duplicate_mailbox', 'A mailbox can be assigned only once.');
  const mailboxes: Array<{ id: number }> = [];
  for (const address of addresses) {
    const mailbox = await first<{ id: number }>(c.env.DB,
      `SELECT m.id FROM mailboxes m JOIN domains d ON d.id = m.domain_id
        WHERE lower(m.address) = ? AND d.status = 'active'`, address);
    if (!mailbox) throw new HttpError(404, 'mailbox_unavailable', 'An assigned mailbox is no longer available. Contact a Portal administrator.');
    mailboxes.push(mailbox);
  }
  const emailOwner = await first<{ id: number }>(c.env.DB, 'SELECT id FROM users WHERE email = ? AND id != ?', input.email.toLowerCase(), user.id);
  if (emailOwner) throw conflict('The Portal email conflicts with another OpenInbox account. Ask the OpenInbox owner to review it.');
  const statements: D1PreparedStatement[] = [
    c.env.DB.prepare("UPDATE users SET email = ?, name = ?, status = 'active', role = 'member' WHERE id = ? AND auth_source = 'portal'").bind(input.email.toLowerCase(), input.name, user.id),
    c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id),
    c.env.DB.prepare('DELETE FROM mailbox_members WHERE user_id = ?').bind(user.id),
  ];
  for (const mailbox of mailboxes) statements.push(c.env.DB.prepare('INSERT INTO mailbox_members (mailbox_id, user_id, can_send) VALUES (?, ?, 1)').bind(mailbox.id, user.id));
  statements.push(auditStmt(c.env.DB, { action: 'portal.user_restored', target: assertion.sub, details: { mailboxAddresses: addresses }, ip: clientIp(c) }));
  await c.env.DB.batch(statements);
  return c.json({ ok: true, mailboxAddresses: addresses });
});

function safeAssertionErrorMessage(err: unknown): string {
  const msg = err instanceof Error ? err.message : '';
  if (msg.includes('not configured')) {
    return 'Worker Portal SSO variables are missing (PORTAL_SSO_PUBLIC_KEY / PORTAL_SSO_ISSUER / PORTAL_SSO_AUDIENCE).';
  }
  if (msg.includes('PORTAL_SSO_PUBLIC_KEY is invalid')) {
    return 'Worker PORTAL_SSO_PUBLIC_KEY is invalid or malformed.';
  }
  if (msg.includes('signature')) {
    return 'Assertion signature failed: Worker PORTAL_SSO_PUBLIC_KEY does not match Portal OPENINBOX_SSO_PRIVATE_KEY.';
  }
  if (msg.includes('issuer or audience')) {
    return 'Assertion issuer or audience mismatch: verify PORTAL_SSO_ISSUER matches Portal PORTAL_URL and PORTAL_SSO_AUDIENCE matches OPENINBOX_SSO_AUDIENCE.';
  }
  return 'The Portal administrator assertion is expired or invalid.';
}

async function adminAssertion(c: Context<AppBindings>) {
  const authorization = c.req.header('authorization') ?? '';
  const token = authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
  if (!token) throw unauthorized('A Portal administrator assertion is required.');
  let assertion;
  try {
    assertion = await verifyPortalAssertion(c.env, token, 'openinbox:admin');
  } catch (err) {
    throw unauthorized(safeAssertionErrorMessage(err));
  }
  await consumePortalJti(c.env.DB, assertion.jti, assertion.exp);
  return assertion;
}

portal.get('/admin/mailboxes', async (c) => {
  await adminAssertion(c);
  const rows = await c.env.DB.prepare(
    `SELECT m.address, m.display_name, m.kind
       FROM mailboxes m JOIN domains d ON d.id = m.domain_id
      WHERE d.status = 'active'
      ORDER BY m.address COLLATE NOCASE`,
  ).all<{ address: string; display_name: string; kind: string }>();
  return c.json(rows.results.map((row) => ({ address: row.address, displayName: row.display_name, kind: row.kind })));
});

// Portal operations deliberately expose only the infrastructure settings the Portal UI owns.
// They reuse OpenInbox validators/services and never forward arbitrary native-admin paths.
const portalAppBase = (c: { req: { url: string } }, settings: AppSettings) => settings.appUrl ?? new URL(c.req.url).origin;

portal.get('/admin/overview', async (c) => {
  await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const [data, storage] = await Promise.all([overview(c.env, settings), storageSummary(c.env, settings)]);
  const daysUntilFull = await growthEstimate(c.env.DB, storage.d1Bytes);
  return c.json({ ...data, storage: { ...storage, daysUntilFull }, version: __APP_VERSION__ });
});

portal.get('/admin/usage', async (c) => {
  await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  return c.json(await cloudflareUsage(c.env, settings, c.req.query('fresh') === '1'));
});

portal.get('/admin/domains', async (c) => {
  await adminAssertion(c);
  const rows = await all<DomainRow & { health?: string; health_checked_at?: number | null }>(c.env.DB, 'SELECT * FROM domains ORDER BY name');
  const counts = await all<{ domain_id: number; n: number }>(c.env.DB, 'SELECT domain_id, COUNT(*) AS n FROM addresses GROUP BY domain_id');
  const logos = new Map((await all<{ domain_id: number; updated_at: number }>(c.env.DB, 'SELECT domain_id, updated_at FROM sender_logos')).map((l) => [l.domain_id, l.updated_at]));
  return c.json(rows.map((d) => ({
    id: d.id,
    name: d.name,
    zoneId: d.zone_id,
    status: d.status,
    catchAllMailboxId: d.catch_all_mailbox_id,
    providerId: d.provider_id,
    appHostname: d.app_hostname,
    logoUpdatedAt: logos.get(d.id) ?? null,
    addresses: counts.find((x) => x.domain_id === d.id)?.n ?? 0,
    health: d.health_checked_at ? parseJson(d.health ?? '', null) : null,
    healthCheckedAt: d.health_checked_at ?? null,
    setup: domainStatePayload(d),
    createdAt: d.created_at,
  })));
});

portal.get('/admin/zones', async (c) => {
  await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const cf = await requireCf(c.env, settings);
  const zones = await listZones(cf, settings.cfAccountId);
  const taken = new Set((await all<{ name: string }>(c.env.DB, 'SELECT name FROM domains')).map((d) => d.name));
  const access = await zoneAccess(cf, zones.filter((z) => !taken.has(z.name)).map((z) => z.id));
  return c.json(zones.map((z) => ({ id: z.id, name: z.name, status: z.status, connected: taken.has(z.name), usable: access.get(z.id) ?? null })));
});

portal.get('/admin/zones/:zoneId', async (c) => {
  await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  return c.json(await inspectZone(await requireCf(c.env, settings), c.req.param('zoneId'), settings.cfWorkerName));
});

portal.post('/admin/domains', async (c) => {
  const actor = await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const cf = await requireCf(c.env, settings);
  requireWorker(settings);
  const input = await body(c, addDomainSchema);
  const zone = await cf.get<{ id: string; name: string }>(`/zones/${input.zoneId}`);
  const inspection = await inspectZone(cf, input.zoneId, settings.cfWorkerName);
  if (inspection.mxState === 'other' && !input.replaceMx) throw new HttpError(409, 'mx_conflict', `${zone.name} already receives mail elsewhere. Confirm takeover before continuing.`);
  const domain = await createDomain(c.env.DB, zone, input.replaceMx);
  await auditStmt(c.env.DB, { action: 'portal.domain_added', target: zone.name, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ id: domain.id });
});

portal.post('/admin/domains/:id/setup', async (c) => {
  await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const step = c.req.query('step') as StepId | undefined;
  if (step && !['routing', 'catchall', 'dmarc', 'verify'].includes(step)) throw new HttpError(400, 'invalid_step', 'Unknown domain setup step.');
  if (c.req.query('reset') === '1') await resetDomainSteps(c.env.DB, intId(c, 'id'), c.req.query('replaceMx') === '1' ? true : undefined);
  const r = await runDomainStep(c.env, settings, intId(c, 'id'), step);
  return c.json({ status: r.domain.status, steps: r.steps, done: r.done });
});

portal.post('/admin/domains/:id/check', async (c) => { await adminAssertion(c); return c.json(await checkDomainHealth(c.env, await loadSettings(c.env.DB), intId(c, 'id'))); });

portal.post('/admin/domains/:id/repair', async (c) => {
  await adminAssertion(c);
  const settings = await loadSettings(c.env.DB); const id = intId(c, 'id');
  await resetDomainSteps(c.env.DB, id);
  let r = await runDomainStep(c.env, settings, id);
  for (let i = 0; i < 4 && !r.done && !r.steps.some((s) => s.status === 'error'); i++) r = await runDomainStep(c.env, settings, id);
  const providers = await all<{ provider_id: number }>(c.env.DB, 'SELECT provider_id FROM provider_domains WHERE domain_id = ?', id);
  for (const p of providers) await setupSendingDomain(c.env, settings, p.provider_id, id).catch(() => undefined);
  const health = await checkDomainHealth(c.env, settings, id).catch(() => null);
  return c.json({ steps: r.steps, done: r.done, health });
});

portal.patch('/admin/domains/:id', async (c) => {
  const actor = await adminAssertion(c);
  const id = intId(c, 'id');
  const d = await getDomain(c.env.DB, id);
  const input = await body(c, domainPatchSchema);
  const nextStatus = input.status ?? d.status;
  await run(c.env.DB, 'UPDATE domains SET catch_all_mailbox_id = ?, provider_id = ?, status = COALESCE(?, status) WHERE id = ?', input.catchAllMailboxId === undefined ? d.catch_all_mailbox_id : input.catchAllMailboxId, input.providerId === undefined ? d.provider_id : input.providerId, input.status ?? null, id);
  let disabledAddresses: string[] = [];
  if (nextStatus === 'disabled' && d.status !== 'disabled') {
    const affected = await all<{ address: string }>(c.env.DB, 'SELECT address FROM mailboxes WHERE domain_id = ?', id);
    disabledAddresses = affected.map((row) => row.address.toLowerCase());
    await auditStmt(c.env.DB, { action: 'portal.domain_disabled', target: d.name, details: { actorPortalUserId: actor.sub, disabledAddresses }, ip: clientIp(c) }).run();
  }
  return c.json({ ok: true, domain: d.name, status: nextStatus, disabledAddresses });
});

portal.post('/admin/domains/:id/app-domain', async (c) => {
  const actor = await adminAssertion(c);
  const { subdomain } = await body(c, appDomainSchema);
  const hostname = await attachAppDomain(c.env, await loadSettings(c.env.DB), intId(c, 'id'), subdomain);
  await auditStmt(c.env.DB, { action: 'portal.domain_app_domain', target: hostname, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ hostname, url: `https://${hostname}` });
});

portal.get('/admin/domains/:id/logo', async (c) => {
  await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  return c.json(await getSenderLogo(c.env, settings, portalAppBase(c, settings), intId(c, 'id')));
});

portal.put('/admin/domains/:id/logo', async (c) => {
  const actor = await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const r = await setSenderLogo(c.env, settings, portalAppBase(c, settings), intId(c, 'id'), await body(c, senderLogoSchema));
  await auditStmt(c.env.DB, { action: 'portal.domain_logo_set', target: r.record.name, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json(r);
});

portal.post('/admin/domains/:id/logo/fetch', async (c) => {
  await adminAssertion(c);
  await getDomain(c.env.DB, intId(c, 'id'));
  const { url } = await body(c, logoUrlSchema);
  return c.json({ svg: await fetchLogo(url) });
});

portal.post('/admin/domains/:id/dmarc/enforce', async (c) => {
  const actor = await adminAssertion(c);
  const d = await getDomain(c.env.DB, intId(c, 'id'));
  const dmarc = await enforceDmarc(c.env, await loadSettings(c.env.DB), d.id);
  await auditStmt(c.env.DB, { action: 'portal.domain_dmarc_enforced', target: d.name, details: { actorPortalUserId: actor.sub, record: dmarc.record }, ip: clientIp(c) }).run();
  return c.json(dmarc);
});

portal.delete('/admin/domains/:id/logo', async (c) => {
  const actor = await adminAssertion(c);
  const d = await getDomain(c.env.DB, intId(c, 'id'));
  await removeSenderLogo(c.env, await loadSettings(c.env.DB), d.id);
  await auditStmt(c.env.DB, { action: 'portal.domain_logo_removed', target: d.name, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});

portal.delete('/admin/domains/:id', async (c) => { const actor = await adminAssertion(c); const d = await getDomain(c.env.DB, intId(c, 'id')); await deleteDomain(c.env, await loadSettings(c.env.DB), d.id); await auditStmt(c.env.DB, { action: 'portal.domain_removed', target: d.name, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run(); return c.json({ ok: true, domain: d.name }); });

portal.get('/admin/mailbox-admin', async (c) => { await adminAssertion(c); return c.json(await listMailboxesAdmin(c.env.DB)); });
portal.get('/admin/mailboxes/:id', async (c) => {
  await adminAssertion(c);
  const m = await getMailbox(c.env.DB, intId(c, 'id'));
  return c.json({ id: m.id, address: m.address, displayName: m.display_name, kind: m.kind, ...mailboxSettings(m) });
});
portal.post('/admin/mailboxes', async (c) => {
  const actor = await adminAssertion(c); const input = await body(c, createMailboxSchema); const id = await createMailbox(c.env.DB, input);
  await auditStmt(c.env.DB, { action: 'portal.mailbox_created', target: String(id), details: { actorPortalUserId: actor.sub, localPart: input.localPart }, ip: clientIp(c) }).run();
  return c.json({ id });
});
portal.patch('/admin/mailboxes/:id', async (c) => {
  const actor = await adminAssertion(c);
  const id = intId(c, 'id');
  await updateMailbox(c.env.DB, id, await body(c, updateMailboxSchema));
  await auditStmt(c.env.DB, { action: 'portal.mailbox_updated', target: String(id), details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});
portal.post('/admin/mailboxes/:id/aliases', async (c) => {
  const actor = await adminAssertion(c);
  const { localPart, domainId } = await body(c, aliasSchema);
  const address = await addAlias(c.env.DB, intId(c, 'id'), localPart, domainId);
  await auditStmt(c.env.DB, { action: 'portal.alias_created', target: address, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ address });
});
portal.delete('/admin/mailboxes/:id/aliases/:aliasId', async (c) => {
  const actor = await adminAssertion(c);
  const mailboxId = intId(c, 'id');
  const aliasId = intId(c, 'aliasId');
  await removeAlias(c.env.DB, mailboxId, aliasId);
  await auditStmt(c.env.DB, { action: 'portal.alias_removed', target: `${mailboxId}:${aliasId}`, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});
portal.delete('/admin/mailboxes/:id', async (c) => {
  const actor = await adminAssertion(c); const id = intId(c, 'id'); const mailbox = await getMailbox(c.env.DB, id);
  const input = await body(c, z.object({ confirmAddress: z.string().trim().email().max(320) }));
  if (input.confirmAddress.toLowerCase() !== mailbox.address.toLowerCase()) throw new HttpError(400, 'confirmation_mismatch', 'Confirm the exact mailbox address before deletion.');
  const raws = await deleteMailbox(c.env.DB, id);
  await deleteBlobs(c.env, await loadSettings(c.env.DB), [...raws.d1.map((key) => ({ raw_key: key, raw_store: 'd1' as const })), ...raws.r2.map((key) => ({ raw_key: key, raw_store: 'r2' as const }))]);
  await auditStmt(c.env.DB, { action: 'portal.mailbox_deleted', target: mailbox.address, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true, address: mailbox.address.toLowerCase() });
});

portal.get('/admin/cloudflare', async (c) => {
  await adminAssertion(c); const settings = await loadSettings(c.env.DB); const cf = await cfFromEnv(c.env, settings).catch(() => null);
  if (!cf) return c.json({ connected: false, source: null, permissions: [] });
  const token = await verifyToken(cf); const zone = await first<{ zone_id: string }>(c.env.DB, 'SELECT zone_id FROM domains LIMIT 1');
  const permissions = token.valid && settings.cfAccountId ? await checkPermissions(cf, settings.cfAccountId, zone?.zone_id ?? null) : [];
  return c.json({ connected: token.valid, message: token.message, source: c.env.CF_API_TOKEN ? 'secret' : 'stored', account: { id: settings.cfAccountId, name: settings.cfAccountName }, worker: { name: settings.cfWorkerName, subdomain: settings.cfWorkersSubdomain, d1Id: settings.cfD1Id }, permissions });
});
portal.post('/admin/cloudflare/token', async (c) => {
  const actor = await adminAssertion(c); const { token } = await body(c, setupTokenSchema); if (c.env.CF_API_TOKEN) throw conflict('The token is configured as a Worker secret; update it in Cloudflare instead.');
  const cf = new Cloudflare(token, c.env.CF_API_BASE || DEFAULT_CF_API); const check = await verifyToken(cf);
  if (!check.valid) throw new HttpError(400, 'invalid_token', check.message ?? 'Cloudflare rejected this token.');
  await saveSettings(c.env.DB, { cfTokenEnc: await encrypt(c.env, token) }); await auditStmt(c.env.DB, { action: 'portal.cloudflare_token_replaced', target: actor.sub, ip: clientIp(c) }).run(); return c.json({ ok: true });
});
portal.post('/admin/cloudflare/detect', async (c) => { await adminAssertion(c); const settings = await loadSettings(c.env.DB, true); const cf = await requireCf(c.env, settings); const id = await detectWorker(cf, new URL(c.req.url).host, c.env.WORKER_NAME); await saveSettings(c.env.DB, { cfAccountId: id.accountId, cfAccountName: id.accountName, cfWorkerName: id.workerName, cfWorkersSubdomain: id.workersSubdomain, cfD1Id: id.d1Id }); return c.json(id); });

portal.get('/admin/settings', async (c) => { await adminAssertion(c); const s = await loadSettings(c.env.DB); return c.json({ instanceName: s.instanceName, maxInboundMb: s.maxInboundMb, trashRetentionDays: s.trashRetentionDays, spamRetentionDays: s.spamRetentionDays, spamPolicy: s.spamPolicy, remoteImages: s.remoteImages, senderLogos: s.senderLogos, appUrl: s.appUrl }); });
portal.patch('/admin/settings', async (c) => { const actor = await adminAssertion(c); const input = await body(c, settingsSchema); const before = await loadSettings(c.env.DB); await saveSettings(c.env.DB, { ...input, ...(input.appUrl !== undefined ? { appUrl: input.appUrl.replace(/\/$/, '') } : {}) }); if (input.senderLogos === 'on' && before.senderLogos !== 'on') await noteRecentSenders(c.env.DB); await auditStmt(c.env.DB, { action: 'portal.settings_updated', target: actor.sub, details: input, ip: clientIp(c) }).run(); return c.json({ ok: true }); });

portal.get('/admin/storage', async (c) => {
  await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const summary = await storageSummary(c.env, settings);
  let config: { bucket: string; accessKeyId: string } | null = null;
  if (settings.r2Enc) {
    try {
      const parsed = JSON.parse(await (await import('../lib/crypto')).decrypt(c.env, settings.r2Enc));
      config = { bucket: parsed.bucket, accessKeyId: `${String(parsed.accessKeyId).slice(0, 6)}…` };
    } catch { /* masked config unavailable */ }
  }
  let r2Enabled: boolean | null = null;
  let bucketPermission = false;
  let buckets: string[] = [];
  const cf = await cfFromEnv(c.env, settings).catch(() => null);
  if (cf && settings.cfAccountId) {
    try {
      const list = await cf.get<{ buckets?: { name: string }[] }>(`/accounts/${settings.cfAccountId}/r2/buckets`);
      buckets = (list?.buckets ?? []).map((b) => b.name);
      r2Enabled = true;
      bucketPermission = true;
    } catch (e) {
      r2Enabled = /10042|enable R2/i.test(errorMessage(e)) ? false : null;
    }
  }
  return c.json({ mode: settings.storageMode, configured: !!config, ...config, summary, r2Enabled, bucketPermission, buckets, accountId: settings.cfAccountId });
});

portal.post('/admin/storage/bucket', async (c) => {
  const actor = await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const cf = await requireCf(c.env, settings);
  const raw = await c.req.json().catch(() => ({})) as { bucket?: string };
  const name = (raw.bucket || 'openinbox-mail').toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(name)) throw badRequest('Bucket names use 3-63 lowercase letters, digits and dashes.');
  try {
    await cf.request('POST', `/accounts/${settings.cfAccountId}/r2/buckets`, { name });
  } catch (e) {
    if (!/already exists|10004/i.test(errorMessage(e))) throw new HttpError(400, 'bucket_failed', errorMessage(e));
  }
  await auditStmt(c.env.DB, { action: 'portal.storage_bucket_created', target: name, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ bucket: name });
});
portal.post('/admin/storage/r2', async (c) => { const actor = await adminAssertion(c); const settings = await loadSettings(c.env.DB); if (!settings.cfAccountId) throw conflict('Connect and detect the Cloudflare account before configuring R2.'); const input = await body(c, r2Schema); const config: R2Config = { accountId: settings.cfAccountId, bucket: input.bucket, accessKeyId: input.accessKeyId, secretAccessKey: input.secretAccessKey }; try { await new R2S3Store(config).selfTest(); } catch (e) { throw new HttpError(400, 'r2_test_failed', `R2 test failed: ${errorMessage(e)}`); } await saveSettings(c.env.DB, { r2Enc: await encryptJson(c.env, config), storageMode: 'r2' }); await auditStmt(c.env.DB, { action: 'portal.storage_r2_enabled', target: input.bucket, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run(); return c.json({ ok: true }); });
portal.post('/admin/storage/test', async (c) => { await adminAssertion(c); const s = await loadSettings(c.env.DB); if (!s.r2Enc) throw conflict('R2 is not configured.'); try { await new R2S3Store(JSON.parse(await (await import('../lib/crypto')).decrypt(c.env, s.r2Enc)) as R2Config).selfTest(); return c.json({ ok: true }); } catch (e) { return c.json({ ok: false, message: errorMessage(e) }); } });
portal.post('/admin/storage/mode', async (c) => { const actor = await adminAssertion(c); const { mode } = await body(c, z.object({ mode: z.enum(['text', 'r2']) })); const s = await loadSettings(c.env.DB); if (mode === 'r2' && !s.r2Enc) throw conflict('Configure R2 before switching storage to R2.'); await saveSettings(c.env.DB, { storageMode: mode }); await auditStmt(c.env.DB, { action: 'portal.storage_mode', target: mode, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run(); return c.json({ ok: true }); });

// Provider secrets are accepted only by the OpenInbox Worker, encrypted in D1 by the existing
// provider service, and returned only as masked metadata. Portal never persists or logs them.
portal.get('/admin/providers', async (c) => {
  await adminAssertion(c);
  return c.json(await listProviders(c.env));
});

portal.post('/admin/providers', async (c) => {
  const actor = await adminAssertion(c);
  const input = await body(c, providerSchema);
  const settings = await loadSettings(c.env.DB);
  const result = await connectProvider(c.env, settings, input);
  const domainResults = [];
  if (PROVIDER_INFO[input.type].hasDomainApi) {
    const domains = await c.env.DB.prepare("SELECT id FROM domains WHERE status != 'disabled'").all<{ id: number }>();
    for (const domain of domains.results) {
      try {
        const setup = await import('../services/providers').then(({ setupSendingDomain }) => setupSendingDomain(c.env, settings, result.id, domain.id));
        domainResults.push({ domainId: domain.id, status: setup.status });
      } catch {
        domainResults.push({ domainId: domain.id, status: 'failed' });
      }
    }
  }
  await auditStmt(c.env.DB, { action: 'portal.provider_connected', target: input.type, details: { actorPortalUserId: actor.sub, providerId: result.id }, ip: clientIp(c) }).run();
  return c.json({ id: result.id, note: result.note, domains: domainResults });
});

portal.post('/admin/providers/rotate', async (c) => {
  const actor = await adminAssertion(c);
  await run(c.env.DB, 'UPDATE providers SET is_default = 0, priority = 0');
  await auditStmt(c.env.DB, { action: 'portal.providers_rotation_enabled', target: 'all', details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});

portal.patch('/admin/providers/:id', async (c) => {
  const actor = await adminAssertion(c);
  const id = Number(c.req.param('id'));
  if (!Number.isSafeInteger(id) || id < 1) throw new HttpError(400, 'invalid_id', 'Invalid provider ID.');
  await updateProvider(c.env, id, await body(c, providerPatchSchema));
  await auditStmt(c.env.DB, { action: 'portal.provider_updated', target: String(id), details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});

portal.post('/admin/providers/:id/test', async (c) => {
  await adminAssertion(c);
  const id = Number(c.req.param('id'));
  if (!Number.isSafeInteger(id) || id < 1) throw new HttpError(400, 'invalid_id', 'Invalid provider ID.');
  return c.json(await testProvider(c.env, id));
});

portal.delete('/admin/providers/:id', async (c) => {
  const actor = await adminAssertion(c);
  const id = Number(c.req.param('id'));
  if (!Number.isSafeInteger(id) || id < 1) throw new HttpError(400, 'invalid_id', 'Invalid provider ID.');
  await deleteProvider(c.env, id);
  await auditStmt(c.env.DB, { action: 'portal.provider_removed', target: String(id), details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});

portal.post('/admin/providers/:id/domains/:domainId', async (c) => {
  await adminAssertion(c);
  return c.json(await setupSendingDomain(c.env, await loadSettings(c.env.DB), intId(c, 'id'), intId(c, 'domainId')));
});

portal.post('/admin/providers/:id/domains/:domainId/check', async (c) => {
  await adminAssertion(c);
  return c.json(await checkSendingDomain(c.env, intId(c, 'id'), intId(c, 'domainId')));
});

// Mailflow, failures, suppressions, blocked senders, forwarding, and audit logs.
portal.get('/admin/audit', async (c) => {
  await adminAssertion(c);
  const beforeParam = c.req.query('before');
  const before = beforeParam ? Number(beforeParam) : Number.MAX_SAFE_INTEGER;
  const rows = await all<{ id: number; action: string; target: string | null; details: string | null; ip: string | null; created_at: number; name: string | null; email: string | null }>(
    c.env.DB,
    'SELECT a.id, a.action, a.target, a.details, a.ip, a.created_at, u.name, u.email FROM audit_log a LEFT JOIN users u ON u.id = a.user_id WHERE a.created_at < ? ORDER BY a.created_at DESC LIMIT 100',
    Number.isFinite(before) ? before : Number.MAX_SAFE_INTEGER,
  );
  return c.json(rows.map((r) => ({ id: r.id, action: r.action, target: r.target, details: parseJson(r.details, null), ip: r.ip, at: r.created_at, by: r.name ?? r.email })));
});

portal.get('/admin/mailflow', async (c) => {
  await adminAssertion(c);
  const beforeParam = c.req.query('before');
  const before = beforeParam ? Number(beforeParam) : Number.MAX_SAFE_INTEGER;
  const status = c.req.query('status');
  const rows = await all<{ id: number; received_at: number; mail_from: string; rcpt_to: string; subject: string; size: number; status: string; reason: string | null }>(
    c.env.DB,
    `SELECT * FROM inbound_log WHERE received_at < ? ${status ? 'AND status = ?' : ''} ORDER BY received_at DESC LIMIT 100`,
    Number.isFinite(before) ? before : Number.MAX_SAFE_INTEGER,
    ...(status ? [status] : []),
  );
  return c.json(rows.map((r) => ({ id: r.id, at: r.received_at, from: r.mail_from, to: r.rcpt_to, subject: r.subject, size: r.size, status: r.status, reason: r.reason })));
});

portal.get('/admin/mailflow/cloudflare', async (c) => {
  await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const cf = await requireCf(c.env, settings);
  const zones = await all<{ zone_id: string; name: string }>(c.env.DB, 'SELECT zone_id, name FROM domains');
  const since = new Date(Date.now() - 24 * 3_600_000).toISOString();
  const out: { domain: string; datetime: string; from: string; to: string; subject: string; status: string; action: string; errorDetail: string | null; spf: string; dkim: string; dmarc: string }[] = [];
  for (const z of zones) {
    try {
      const r = await cf.graphql<{ viewer: { zones: { emailRoutingAdaptive: Omit<(typeof out)[number], 'domain'>[] }[] } }>(
        `query($zoneTag: string, $since: Time) { viewer { zones(filter: { zoneTag: $zoneTag }) {
          emailRoutingAdaptive(limit: 50, filter: { datetime_geq: $since }, orderBy: [datetime_DESC]) { datetime from to subject status action errorDetail spf dkim dmarc }
        } } }`,
        { zoneTag: z.zone_id, since },
      );
      for (const e of r.viewer.zones[0]?.emailRoutingAdaptive ?? []) out.push({ domain: z.name, ...e });
    } catch (e) {
      return c.json({ available: false, reason: /authoriz|permission/i.test(errorMessage(e)) ? 'The token needs Zone Analytics: Read.' : errorMessage(e), events: [] });
    }
  }
  out.sort((a, b) => b.datetime.localeCompare(a.datetime));
  return c.json({ available: true, events: out.slice(0, 100) });
});

portal.get('/admin/failures', async (c) => {
  await adminAssertion(c);
  const rows = await all<{ id: number; thread_id: number; mailbox_id: number; direction: string; status: string; subject: string; from_addr: string; to_addrs: string; error: string | null; attempts: number; send_at: number | null; created_at: number; address: string }>(
    c.env.DB,
    `SELECT g.id, g.thread_id, g.mailbox_id, g.direction, g.status, g.subject, g.from_addr, g.to_addrs, g.error, g.attempts, g.send_at, g.created_at, m.address
       FROM messages g JOIN mailboxes m ON m.id = g.mailbox_id WHERE g.status IN ('failed', 'unparsed') ORDER BY g.created_at DESC LIMIT 200`,
  );
  return c.json(rows.map((r) => ({ id: r.id, threadId: r.thread_id, mailbox: r.address, kind: r.status, subject: r.subject, from: r.from_addr, to: parseJson(r.to_addrs, []), error: r.error, attempts: r.attempts, retryAt: r.send_at, at: r.created_at })));
});

portal.post('/admin/failures/:id/retry', async (c) => {
  await adminAssertion(c);
  return c.json(await retryMessage(c.env, null, intId(c, 'id')));
});

portal.get('/admin/suppressions', async (c) => {
  await adminAssertion(c);
  return c.json(await listSuppressions(c.env.DB));
});

portal.delete('/admin/suppressions/:address', async (c) => {
  const actor = await adminAssertion(c);
  const address = decodeURIComponent(c.req.param('address'));
  await removeSuppression(c.env.DB, address);
  await auditStmt(c.env.DB, { action: 'portal.suppression_removed', target: address, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});

portal.get('/admin/blocked', async (c) => {
  await adminAssertion(c);
  return c.json(
    await all<{ id: number; mailbox_id: number | null; pattern: string; created_at: number; address: string | null }>(
      c.env.DB,
      'SELECT b.id, b.mailbox_id, b.pattern, b.created_at, m.address FROM blocked_senders b LEFT JOIN mailboxes m ON m.id = b.mailbox_id ORDER BY b.created_at DESC',
    ),
  );
});

portal.post('/admin/blocked', async (c) => {
  const actor = await adminAssertion(c);
  const input = await body(c, blockSchema);
  await run(c.env.DB, 'INSERT INTO blocked_senders (id, mailbox_id, pattern, created_at) VALUES (?, ?, ?, ?)', newId(), input.mailboxId ?? null, input.pattern.toLowerCase(), Date.now());
  await auditStmt(c.env.DB, { action: 'portal.sender_blocked', target: input.pattern.toLowerCase(), details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});

portal.delete('/admin/blocked/:id', async (c) => {
  const actor = await adminAssertion(c);
  const id = intId(c, 'id');
  await run(c.env.DB, 'DELETE FROM blocked_senders WHERE id = ?', id);
  await auditStmt(c.env.DB, { action: 'portal.sender_unblocked', target: String(id), details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});

portal.get('/admin/forwarding', async (c) => {
  await adminAssertion(c);
  return c.json(await forwardDestinations(c.env, await loadSettings(c.env.DB), 'always'));
});

portal.post('/admin/forwarding', async (c) => {
  const actor = await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const cf = await requireCf(c.env, settings);
  const { email } = await body(c, destinationSchema);
  const address = email.toLowerCase();
  let created;
  try {
    created = await createDestination(cf, settings.cfAccountId!, address);
  } catch (e) {
    const existing = (await listDestinations(cf, settings.cfAccountId!)).find((d) => d.email.toLowerCase() === address);
    if (!existing) throw new HttpError(400, 'destination_failed', errorMessage(e));
    created = existing;
  }
  await run(
    c.env.DB,
    'INSERT INTO forward_destinations (address, cf_id, verified_at, created_at) VALUES (?, ?, ?, ?) ON CONFLICT (address) DO UPDATE SET cf_id = excluded.cf_id, verified_at = excluded.verified_at',
    address,
    created.id ?? created.tag ?? null,
    created.verified ? Date.parse(created.verified) : null,
    Date.now(),
  );
  await auditStmt(c.env.DB, { action: 'portal.forwarding_added', target: address, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true, verified: !!created.verified });
});

portal.delete('/admin/forwarding/:address', async (c) => {
  const actor = await adminAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const address = decodeURIComponent(c.req.param('address')).toLowerCase();
  const row = await first<{ cf_id: string | null }>(c.env.DB, 'SELECT cf_id FROM forward_destinations WHERE address = ?', address);
  const cf = await cfFromEnv(c.env, settings).catch(() => null);
  if (cf && row?.cf_id && settings.cfAccountId) await deleteDestination(cf, settings.cfAccountId, row.cf_id).catch(() => undefined);
  await run(c.env.DB, 'DELETE FROM forward_destinations WHERE address = ?', address);
  await auditStmt(c.env.DB, { action: 'portal.forwarding_removed', target: address, details: { actorPortalUserId: actor.sub }, ip: clientIp(c) }).run();
  return c.json({ ok: true });
});

portal.put('/admin/users/:portalUserId', async (c) => {
  const actor = await adminAssertion(c);
  const input = await body(c, mailboxesSchema);
  if (input.portalUserId !== c.req.param('portalUserId')) throw forbidden('The target account does not match the signed request.');
  const addresses = [...new Set(input.mailboxAddresses.map((address) => address.toLowerCase()))];
  if (addresses.length !== input.mailboxAddresses.length) throw new HttpError(400, 'duplicate_mailbox', 'A mailbox can be assigned only once.');
  if (input.enabled && addresses.length === 0) throw new HttpError(400, 'mailbox_required', 'Assign at least one mailbox before enabling access.');

  const mailboxes: Array<{ id: number; address: string }> = [];
  for (const address of addresses) {
    const row = await first<{ id: number; address: string }>(
      c.env.DB,
      `SELECT m.id, m.address FROM mailboxes m JOIN domains d ON d.id = m.domain_id
        WHERE lower(m.address) = ? AND d.status = 'active'`,
      address,
    );
    if (!row) throw new HttpError(404, 'mailbox_unavailable', `The mailbox ${address} is not available for assignment.`);
    mailboxes.push(row);
  }

  const existing = await first<{ id: number; auth_source: string; portal_user_id: string | null }>(
    c.env.DB,
    'SELECT id, auth_source, portal_user_id FROM users WHERE portal_user_id = ?',
    input.portalUserId,
  );
  const emailOwner = await first<{ id: number; auth_source: string; portal_user_id: string | null }>(
    c.env.DB,
    'SELECT id, auth_source, portal_user_id FROM users WHERE email = ?',
    input.email.toLowerCase(),
  );
  if (!existing && !input.enabled) {
    return c.json({ ok: true, portalUserId: input.portalUserId, enabled: false, mailboxAddresses: [] });
  }
  if (existing && existing.auth_source !== 'portal') throw conflict('This account is not Portal-managed. It must be reviewed by the OpenInbox owner before it can be linked.');
  if (!existing && emailOwner) throw conflict('This email already belongs to an OpenInbox account. Automatic account linking is blocked; have the OpenInbox owner review it first.');
  if (existing && emailOwner && emailOwner.id !== existing.id) throw conflict('This email already belongs to another OpenInbox account.');

  const userId = existing?.id ?? newId();
  const now = Date.now();
  const audit = auditStmt(c.env.DB, {
    action: input.enabled ? 'portal.user_enabled' : 'portal.user_disabled',
    target: input.portalUserId,
    details: { actorPortalUserId: actor.sub, mailboxAddresses: input.enabled ? addresses : [] },
    ip: clientIp(c),
  });
  const statements: D1PreparedStatement[] = [];
  if (existing) {
    statements.push(c.env.DB.prepare(
      `UPDATE users SET email = ?, name = ?, status = ?, role = 'member', auth_source = 'portal'
        WHERE id = ? AND portal_user_id = ? AND auth_source = 'portal'`,
    ).bind(input.email.toLowerCase(), input.name, input.enabled ? 'active' : 'disabled', userId, input.portalUserId));
  } else {
    statements.push(c.env.DB.prepare(
      `INSERT INTO users (id, email, name, password_hash, role, status, must_change_password, created_at, auth_source, portal_user_id)
       VALUES (?, ?, ?, ?, 'member', ?, 0, ?, 'portal', ?)`,
    ).bind(userId, input.email.toLowerCase(), input.name, await hashPassword(randomToken(32)), input.enabled ? 'active' : 'disabled', now, input.portalUserId));
  }
  // Any provisioning change invalidates existing sessions. Disabled users lose all mailbox
  // grants; enabled users receive exactly the Portal-approved list.
  statements.push(c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId));
  statements.push(c.env.DB.prepare('DELETE FROM mailbox_members WHERE user_id = ?').bind(userId));
  if (input.enabled) {
    for (const mailbox of mailboxes) {
      statements.push(c.env.DB.prepare('INSERT INTO mailbox_members (mailbox_id, user_id, can_send) VALUES (?, ?, 1)').bind(mailbox.id, userId));
    }
  }
  statements.push(audit);
  await c.env.DB.batch(statements);
  return c.json({ ok: true, portalUserId: input.portalUserId, enabled: input.enabled, mailboxAddresses: input.enabled ? addresses : [] });
});

portal.delete('/admin/users/:portalUserId', async (c) => {
  const actor = await adminAssertion(c);
  const portalUserId = c.req.param('portalUserId');
  const deletePersonalMailboxes = c.req.query('deletePersonalMailboxes') !== '0';
  const existing = await first<{ id: number; auth_source: string; email: string }>(
    c.env.DB,
    'SELECT id, auth_source, email FROM users WHERE portal_user_id = ?',
    portalUserId,
  );
  if (!existing) {
    return c.json({ ok: true, portalUserId, deletedUser: false, deletedMailboxes: [] });
  }
  if (existing.auth_source !== 'portal') {
    throw conflict('This account is not Portal-managed and cannot be removed by the Portal.');
  }

  const memberBoxes = deletePersonalMailboxes
    ? await all<{ id: number; address: string; kind: string }>(
        c.env.DB,
        `SELECT m.id, m.address, m.kind
           FROM mailbox_members mm
           JOIN mailboxes m ON m.id = mm.mailbox_id
          WHERE mm.user_id = ?`,
        existing.id,
      )
    : [];

  await c.env.DB.batch([
    c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(existing.id),
    c.env.DB.prepare('DELETE FROM mailbox_members WHERE user_id = ?').bind(existing.id),
    c.env.DB.prepare("DELETE FROM users WHERE id = ? AND portal_user_id = ? AND auth_source = 'portal'").bind(existing.id, portalUserId),
    auditStmt(c.env.DB, {
      action: 'portal.user_deleted',
      target: portalUserId,
      details: { actorPortalUserId: actor.sub, email: existing.email },
      ip: clientIp(c),
    }),
  ]);

  const deletedMailboxes: string[] = [];
  if (deletePersonalMailboxes && memberBoxes.length > 0) {
    const settings = await loadSettings(c.env.DB);
    for (const box of memberBoxes) {
      if (box.kind !== 'personal') continue;
      const remaining = await first<{ cnt: number }>(
        c.env.DB,
        'SELECT COUNT(*) AS cnt FROM mailbox_members WHERE mailbox_id = ?',
        box.id,
      );
      if ((remaining?.cnt ?? 0) > 0) continue;
      const raws = await deleteMailbox(c.env.DB, box.id);
      await deleteBlobs(c.env, settings, [
        ...raws.d1.map((key) => ({ raw_key: key, raw_store: 'd1' as const })),
        ...raws.r2.map((key) => ({ raw_key: key, raw_store: 'r2' as const })),
      ]);
      deletedMailboxes.push(box.address.toLowerCase());
      await auditStmt(c.env.DB, {
        action: 'portal.mailbox_deleted',
        target: box.address,
        details: { actorPortalUserId: actor.sub, reason: 'user_deleted' },
        ip: clientIp(c),
      }).run();
    }
  }

  return c.json({ ok: true, portalUserId, deletedUser: true, deletedMailboxes });
});

async function memberMailAssertion(c: Context<AppBindings>): Promise<SessionUser> {
  const authorization = c.req.header('authorization') ?? '';
  const token = authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
  if (!token) throw unauthorized('A Portal mail assertion is required.');
  let assertion;
  try {
    assertion = await verifyPortalAssertion(c.env, token, 'openinbox:mail');
  } catch (err) {
    throw unauthorized(safeAssertionErrorMessage(err));
  }
  await consumePortalJti(c.env.DB, assertion.jti, assertion.exp);
  const row = await first<{ id: number; email: string; name: string; role: 'owner' | 'admin' | 'member'; status: string; preferences: string }>(
    c.env.DB,
    "SELECT id, email, name, role, status, preferences FROM users WHERE portal_user_id = ? AND auth_source = 'portal'",
    assertion.sub,
  );
  if (!row || row.status !== 'active' || row.email.toLowerCase() !== assertion.email.toLowerCase()) {
    throw forbidden('Your Portal inbox access is not active yet.');
  }
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role,
    mustChangePassword: false,
    totpEnabled: false,
    preferences: parseJson(row.preferences, {}),
    authSource: 'portal',
    portalUserId: assertion.sub,
  };
}

async function memberMailboxScope(c: Context<AppBindings>, user: SessionUser, mailboxParam: string | undefined): Promise<number[]> {
  const access = await accessibleMailboxes(c.env.DB, user);
  if (!access.length) return [];
  if (!mailboxParam || mailboxParam === 'all') return access.map((a) => a.mailboxId);
  const id = Number(mailboxParam);
  if (!Number.isSafeInteger(id) || !access.some((a) => a.mailboxId === id)) throw new HttpError(404, 'mailbox_not_found', 'Mailbox not found.');
  return [id];
}

portal.get('/mail/mailboxes', async (c) => {
  const user = await memberMailAssertion(c);
  const access = await accessibleMailboxes(c.env.DB, user);
  if (!access.length) return c.json([]);
  const ids = access.map((a) => a.mailboxId);
  const placeholdersList = ids.map(() => '?').join(',');
  const [boxes, addresses, unread] = await Promise.all([
    all<{ id: number; address: string; display_name: string; kind: string; signature: string; state: number }>(
      c.env.DB,
      `SELECT id, address, display_name, kind, signature, state FROM mailboxes WHERE id IN (${placeholdersList}) ORDER BY address`,
      ...ids,
    ),
    all<{ id: number; address: string; mailbox_id: number; is_primary: number; display_name: string | null }>(
      c.env.DB,
      `SELECT id, address, mailbox_id, is_primary, display_name FROM addresses WHERE mailbox_id IN (${placeholdersList}) ORDER BY is_primary DESC, address`,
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
      addresses: addresses.filter((a) => a.mailbox_id === b.id).map((a) => ({ id: a.id, address: a.address, isPrimary: !!a.is_primary, displayName: a.display_name })),
      unread: unread[b.id] ?? {},
    })),
  );
});

portal.get('/mail/threads', async (c) => {
  const user = await memberMailAssertion(c);
  try {
    c.executionCtx.waitUntil(purgeUnstarredPortalThreads(c.env, 10).catch(() => undefined));
  } catch {
    // executionCtx unavailable in isolated test contexts
  }
  const mailboxIds = await memberMailboxScope(c, user, c.req.query('mailbox'));
  if (!mailboxIds.length) return c.json({ threads: [], nextCursor: null });
  const view = (c.req.query('view') ?? 'inbox') as Folder | 'label' | 'scheduled' | 'assigned';
  if (![...FOLDERS, 'label', 'scheduled', 'assigned'].includes(view)) throw badRequest('Unknown view.');
  const labelId = c.req.query('label') ? Number(c.req.query('label')) : undefined;
  return c.json(await listThreads(c.env.DB, { mailboxIds, view, labelId, userId: user.id, cursor: c.req.query('cursor') }));
});

portal.get('/mail/search', async (c) => {
  const user = await memberMailAssertion(c);
  const q = (c.req.query('q') ?? '').slice(0, 500);
  if (!q.trim()) return c.json({ threads: [] });
  const mailboxIds = await memberMailboxScope(c, user, c.req.query('mailbox'));
  if (!mailboxIds.length) return c.json({ threads: [] });
  return c.json({ threads: await searchThreads(c.env.DB, mailboxIds, q) });
});

portal.get('/mail/threads/:id', async (c) => {
  const user = await memberMailAssertion(c);
  const t = await assertThread(c.env.DB, user, intId(c, 'id'));
  const data = await getThread(c.env.DB, t.threadId);
  if ((await loadSettings(c.env.DB)).senderLogos === 'on') await withSenderLogos(c.env.DB, data.messages);
  return c.json({ ...data, canSend: t.canSend });
});

portal.get('/mail/messages/:id/body', async (c) => {
  const user = await memberMailAssertion(c);
  const m = await assertMessage(c.env.DB, user, intId(c, 'id'));
  return c.json(await messageBody(c.env.DB, m.messageId));
});

portal.get('/mail/attachments/:id', async (c) => {
  const user = await memberMailAssertion(c);
  const a = await first<{ id: number; message_id: number; filename: string; content_type: string; stored: number }>(
    c.env.DB,
    'SELECT id, message_id, filename, content_type, stored FROM attachments WHERE id = ?',
    intId(c, 'id'),
  );
  if (!a) throw new HttpError(404, 'not_found', 'Attachment not found.');
  await assertMessage(c.env.DB, user, a.message_id);
  if (!a.stored) throw new HttpError(404, 'not_stored', 'This attachment was not stored. Enable R2 storage to download attachments.');
  const bytes = await attachmentBytes(c.env, await loadSettings(c.env.DB), a.id);
  if (!bytes) throw new HttpError(404, 'not_found', 'Attachment data is no longer available.');
  const b64u = toBase64Url(bytes);
  return c.json({
    filename: a.filename || 'attachment',
    contentType: a.content_type || 'application/octet-stream',
    base64: b64u.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64u.length + 3) % 4),
  });
});

portal.post('/mail/threads/actions', async (c) => {
  const user = await memberMailAssertion(c);
  const input = await body(c, threadActionSchema);
  const threads: { id: number; mailboxId: number }[] = [];
  const ACTION_CHUNK = 90;
  for (let i = 0; i < input.threadIds.length; i += ACTION_CHUNK) {
    const ids = input.threadIds.slice(i, i + ACTION_CHUNK);
    const idPlaceholders = ids.map(() => '?').join(',');
    const rows = await all<{ id: number; mailbox_id: number }>(
      c.env.DB,
      `SELECT t.id, t.mailbox_id FROM threads t JOIN mailbox_members mm ON mm.mailbox_id = t.mailbox_id AND mm.user_id = ? WHERE t.id IN (${idPlaceholders})`,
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

portal.post('/mail/drafts', async (c) => {
  const user = await memberMailAssertion(c);
  const input = await body(c, composeSchema);
  await assertMailbox(c.env.DB, user, input.mailboxId, true);
  return c.json(await saveDraft(c.env, user, input));
});

portal.put('/mail/drafts/:id', async (c) => {
  const user = await memberMailAssertion(c);
  const input = await body(c, composeSchema);
  await assertMailbox(c.env.DB, user, input.mailboxId, true);
  return c.json(await saveDraft(c.env, user, input, intId(c, 'id')));
});

portal.delete('/mail/drafts/:id', async (c) => {
  const user = await memberMailAssertion(c);
  await deleteDraft(c.env, user, intId(c, 'id'));
  return c.json({ ok: true });
});

portal.post('/mail/drafts/:id/send', async (c) => {
  const user = await memberMailAssertion(c);
  const { sendAt } = await body(c, sendSchema);
  return c.json(await sendDraft(c.env, user, intId(c, 'id'), sendAt));
});

const portalUploadSchema = z.object({
  filename: z.string().trim().min(1).max(200),
  contentType: z.string().trim().max(100).default('application/octet-stream'),
  base64: z.string().min(1).max(6_000_000),
});

portal.post('/mail/uploads', async (c) => {
  const user = await memberMailAssertion(c);
  const settings = await loadSettings(c.env.DB);
  const store = settings.storageMode === 'r2' ? await r2Store(c.env, settings) : null;
  if (!store) throw new HttpError(409, 'attachments_disabled', 'Attachments require R2 storage. Enable R2 in Worker/OpenInbox settings first.');
  const input = await body(c, portalUploadSchema);
  const cleanB64 = input.base64.includes(',') ? input.base64.slice(input.base64.indexOf(',') + 1) : input.base64;
  let bytes: Uint8Array;
  try {
    bytes = fromBase64Url(cleanB64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
  } catch {
    throw badRequest('Invalid file payload.');
  }
  if (!bytes.byteLength || bytes.byteLength > 3_500_000) {
    throw badRequest('Files uploaded via the Portal must be 3.5 MB or smaller.');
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

portal.delete('/mail/uploads/:id', async (c) => {
  const user = await memberMailAssertion(c);
  const u = await first<{ storage_key: string }>(c.env.DB, 'SELECT storage_key FROM uploads WHERE id = ? AND user_id = ?', c.req.param('id'), user.id);
  if (!u) throw notFound();
  const settings = await loadSettings(c.env.DB);
  await (await r2Store(c.env, settings))?.delete([u.storage_key]).catch(() => undefined);
  await run(c.env.DB, 'DELETE FROM uploads WHERE id = ?', c.req.param('id'));
  return c.json({ ok: true });
});
