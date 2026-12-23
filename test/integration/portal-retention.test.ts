import { beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import { Client, deliver, email, setupInstance } from '../helpers/client';
import { useFakeApis } from '../helpers/fake';
import { SENT_MAIL_RETENTION_DAYS, UNSTARRED_MAIL_RETENTION_DAYS } from '../../src/shared/constants';
import { decrypt, encrypt } from '../../src/worker/lib/crypto';
import { purgeExpiredRetention } from '../../src/worker/services/retention';

async function generateEs256KeyPair() {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const spki = (await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer;
  const b64 = btoa(String.fromCharCode(...new Uint8Array(spki)));
  const pem = `-----BEGIN PUBLIC KEY-----\n${b64.match(/.{1,64}/g)?.join('\n')}\n-----END PUBLIC KEY-----`;
  return { privateKey: pair.privateKey, publicPem: pem };
}

function toB64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function signPortalJwt(
  privateKey: CryptoKey,
  claims: { sub: string; email: string; name: string; scope: string; iss?: string; aud?: string; jti?: string },
) {
  const now = Math.floor(Date.now() / 1000);
  const header = toB64Url(new TextEncoder().encode(JSON.stringify({ alg: 'ES256', typ: 'JWT' })));
  const payload = toB64Url(
    new TextEncoder().encode(
      JSON.stringify({
        iss: claims.iss ?? 'https://portal.example.test',
        aud: claims.aud ?? 'codemo-openinbox',
        sub: claims.sub,
        email: claims.email,
        name: claims.name,
        scope: claims.scope,
        jti: claims.jti ?? `${crypto.randomUUID()}-${Date.now()}`,
        iat: now,
        exp: now + 30,
      }),
    ),
  );
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(`${header}.${payload}`),
  );
  return `${header}.${payload}.${toB64Url(new Uint8Array(sig))}`;
}

describe('portal mail bridge and 30-day sent retention title logs', () => {
  let admin: Client;
  let keys: { privateKey: CryptoKey; publicPem: string };

  beforeEach(async () => {
    useFakeApis();
    keys = await generateEs256KeyPair();
    admin = new Client({
      PORTAL_SSO_PUBLIC_KEY: keys.publicPem,
      PORTAL_SSO_ISSUER: 'https://portal.example.test',
      PORTAL_SSO_AUDIENCE: 'codemo-openinbox',
      PORTAL_ORIGIN: 'https://portal.example.test',
    });
    await setupInstance(admin);
    await admin.post('/api/admin/providers', { type: 'resend', config: { apiKey: 're_test_key_123' } });
  });

  it('auto-deletes unstarred received threads after 16d and unstarred sent threads after 30d while preserving sent title logs', async () => {
    const boxes = await admin.get('/api/admin/mailboxes');
    const mailboxId = boxes[0].id;
    const now = Date.now();
    const day = 24 * 60 * 60 * 1000;

    // 1. Old unstarred inbound (> 16 days): should be deleted.
    await deliver(email({ subject: 'Old Unstarred Newsletter', messageId: 'old-in@sender.test' }), {
      from: 'news@sender.test',
      to: 'admin@example.com',
    });
    // 2. Old starred inbound (> 16 days): must survive.
    await deliver(email({ subject: 'Old Starred Receipt', messageId: 'star-in@sender.test' }), {
      from: 'billing@sender.test',
      to: 'admin@example.com',
    });

    const inbox = await admin.get('/api/threads?mailbox=all&view=inbox');
    const oldInId = inbox.threads.find((t: { subject: string }) => t.subject === 'Old Unstarred Newsletter').id;
    const starredInId = inbox.threads.find((t: { subject: string }) => t.subject === 'Old Starred Receipt').id;

    await admin.post('/api/threads/actions', { threadIds: [starredInId], action: 'star' });
    await env.DB.prepare('UPDATE threads SET last_message_at = ? WHERE id IN (?, ?)').bind(now - (UNSTARRED_MAIL_RETENTION_DAYS + 2) * day, oldInId, starredInId).run();

    // 3. Old unstarred sent thread (> 30 days): thread/body/message deleted, title log kept permanently!
    const oldDraft = await admin.post('/api/drafts', {
      mailboxId,
      from: 'admin@example.com',
      to: [{ name: 'Alice', address: 'alice@client.test' }],
      subject: 'Project Milestone Invoice Q4',
      html: '<p>Full heavy invoice HTML body</p>',
    });
    await admin.post(`/api/drafts/${oldDraft.id}/send`, {});

    // 4. Recent unstarred sent thread (10 days old): stays active in Sent.
    const freshDraft = await admin.post('/api/drafts', {
      mailboxId,
      from: 'admin@example.com',
      to: [{ name: 'Bob', address: 'bob@client.test' }],
      subject: 'Fresh Weekly Status Report',
      html: '<p>Recent status</p>',
    });
    await admin.post(`/api/drafts/${freshDraft.id}/send`, {});

    // 5. Old STARRED sent thread (> 30 days): must survive untouched.
    const starredDraft = await admin.post('/api/drafts', {
      mailboxId,
      from: 'admin@example.com',
      to: [{ name: 'VIP', address: 'vip@client.test' }],
      subject: 'Starred Signed Contract',
      html: '<p>Important contract</p>',
    });
    await admin.post(`/api/drafts/${starredDraft.id}/send`, {});
    await admin.post('/api/threads/actions', { threadIds: [starredDraft.threadId], action: 'star' });

    await env.DB.prepare('UPDATE threads SET last_sent_at = ?, last_message_at = ? WHERE id IN (?, ?)')
      .bind(now - (SENT_MAIL_RETENTION_DAYS + 3) * day, now - (SENT_MAIL_RETENTION_DAYS + 3) * day, oldDraft.threadId, starredDraft.threadId)
      .run();
    await env.DB.prepare('UPDATE threads SET last_sent_at = ?, last_message_at = ? WHERE id = ?')
      .bind(now - 10 * day, now - 10 * day, freshDraft.threadId)
      .run();

    const result = await purgeExpiredRetention({ ...env } as never, 40, now);
    expect(result).toEqual({ unstarredDeleted: 1, sentDeleted: 1 });

    // Non-sent inbound check
    const remainingInbox = await admin.get('/api/threads?mailbox=all&view=inbox');
    expect(remainingInbox.threads.map((t: { subject: string }) => t.subject)).toEqual(['Old Starred Receipt']);

    // Sent folder still has fresh sent & starred sent, NOT the 33-day unstarred sent thread
    const remainingSent = await admin.get('/api/threads?mailbox=all&view=sent');
    expect(remainingSent.threads.map((t: { subject: string }) => t.subject).sort()).toEqual([
      'Fresh Weekly Status Report',
      'Starred Signed Contract',
    ]);
    expect(await admin.status('GET', `/api/threads/${oldDraft.threadId}`)).toBe(404);

    // Permanent Sent Email Log still tracks ALL 3 sent titles, including the purged 30d title
    const sentLogsRes = await admin.get('/api/sent-logs?mailbox=all');
    expect(sentLogsRes.retentionDays).toBe(30);
    expect(sentLogsRes.logs).toHaveLength(3);
    const purgedLog = sentLogsRes.logs.find((l: { title: string }) => l.title === 'Project Milestone Invoice Q4');
    expect(purgedLog).toMatchObject({
      title: 'Project Milestone Invoice Q4',
      fromAddr: 'admin@example.com',
      status: 'auto_deleted',
      retentionDays: 30,
      to: [{ name: 'Alice', address: 'alice@client.test' }],
    });
    expect(typeof purgedLog.purgedAt).toBe('number');
  });

  it('serves Portal mail and sent-logs over signed single-use openinbox:mail assertions with isolation', async () => {
    const portalUserId = '11111111-1111-4111-8111-111111111111';
    const otherPortalUserId = '22222222-2222-4222-8222-222222222222';
    const portalClient = new Client({
      PORTAL_SSO_PUBLIC_KEY: keys.publicPem,
      PORTAL_SSO_ISSUER: 'https://portal.example.test',
      PORTAL_SSO_AUDIENCE: 'codemo-openinbox',
      PORTAL_ORIGIN: 'https://portal.example.test',
    });

    // Provision a domain mailbox and assign it to Portal member
    const domains = await portalClient.request('GET', '/api/portal/admin/domains', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}`,
    });
    const domainList = (await domains.json()) as Array<{ id: number }>;
    const createMb = await portalClient.request('POST', '/api/portal/admin/mailboxes', { localPart: 'member', domainId: domainList[0].id, displayName: 'Member Inbox', kind: 'personal', members: [] }, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}`,
    });
    expect(createMb.status).toBe(200);

    const assign = await portalClient.request('PUT', `/api/portal/admin/users/${portalUserId}`, {
      portalUserId,
      email: 'member@personal.test',
      name: 'Member User',
      enabled: true,
      mailboxAddresses: ['member@example.com'],
    }, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}`,
    });
    expect(assign.status).toBe(200);

    // Fetch mailboxes + send email via /api/portal/mail/*
    const mbToken = await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' });
    const mbRes = await portalClient.request('GET', '/api/portal/mail/mailboxes', undefined, { Authorization: `Bearer ${mbToken}` });
    expect(mbRes.status).toBe(200);
    const mbData = (await mbRes.json()) as Array<{ id: number; address: string }>;
    expect(mbData).toHaveLength(1);
    expect(mbData[0].address).toBe('member@example.com');

    // Replaying the same jti must fail
    const replayRes = await portalClient.request('GET', '/api/portal/mail/mailboxes', undefined, { Authorization: `Bearer ${mbToken}` });
    expect(replayRes.status).toBe(401);

    // Create draft & send via Portal mail bridge
    const draftRes = await portalClient.request(
      'POST',
      '/api/portal/mail/drafts',
      {
        mailboxId: mbData[0].id,
        from: 'member@example.com',
        to: [{ name: 'Client', address: 'client@external.test' }],
        subject: 'Logged Portal Send Title',
        html: '<p>Tracked email body</p>',
      },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    expect(draftRes.status).toBe(200);
    const { id: draftId } = (await draftRes.json()) as { id: number };

    const sendRes = await portalClient.request(
      'POST',
      `/api/portal/mail/drafts/${draftId}/send`,
      {},
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    expect(sendRes.status).toBe(200);
    expect(((await sendRes.json()) as { status: string }).status).toBe('sent');

    // Sent logs endpoint returns saved title for this user
    const logsRes = await portalClient.request(
      'GET',
      '/api/portal/mail/sent-logs?mailbox=all',
      undefined,
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    expect(logsRes.status).toBe(200);
    const logsData = (await logsRes.json()) as { logs: Array<{ title: string }> };
    expect(logsData.logs.map((l) => l.title)).toContain('Logged Portal Send Title');

    // Another Portal user without assignment cannot read mailboxes
    const unprovisioned = await portalClient.request(
      'GET',
      '/api/portal/mail/mailboxes',
      undefined,
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: otherPortalUserId, email: 'other@personal.test', name: 'Other', scope: 'openinbox:mail' })}` },
    );
    expect(unprovisioned.status).toBe(403);

    // Direct browser SSO into standalone Worker UI is blocked for security
    const directSsoRes = await portalClient.request(
      'POST',
      '/api/auth/portal-sso',
      undefined,
      {
        Origin: 'https://portal.example.test',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
    );
    expect(directSsoRes.status).toBe(403);
    const directSsoBody = (await directSsoRes.json()) as { error: { code: string } };
    expect(directSsoBody.error.code).toBe('direct_access_disabled');

    // Send limits readiness check succeeds without CSRF header and reports domain/quota status
    const limitsRes = await portalClient.request(
      'GET',
      '/api/portal/mail/send-limits',
      undefined,
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    expect(limitsRes.status).toBe(200);
    const limitsData = (await limitsRes.json()) as {
      limits: { maxRecipients: number; maxAttachmentBytes: number };
      mailboxes: Array<{ address: string; canSend: boolean; domainActive: boolean }>;
    };
    expect(limitsData.limits.maxRecipients).toBe(50);
    expect(limitsData.limits.maxAttachmentBytes).toBe(2_500_000);
    expect(limitsData.mailboxes[0]).toMatchObject({
      address: 'member@example.com',
      canSend: true,
      domainActive: true,
    });

    // Rejects >50 recipients across To/Cc/Bcc cleanly without CSRF error
    const tooManyRes = await portalClient.request(
      'POST',
      '/api/portal/mail/drafts',
      {
        mailboxId: mbData[0].id,
        from: 'member@example.com',
        to: Array.from({ length: 51 }, (_, i) => ({ name: '', address: `u${i}@external.test` })),
        subject: 'Too many',
        html: '<p>Hi</p>',
      },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    expect(tooManyRes.status).toBe(400);

    // Failed draft can be updated and retried once failure is resolved
    const failDraftRes = await portalClient.request(
      'POST',
      '/api/portal/mail/drafts',
      {
        mailboxId: mbData[0].id,
        from: 'member@example.com',
        to: [{ name: 'Bad', address: 'client@external.test' }],
        subject: 'Retryable draft',
        html: '<p>Body</p>',
      },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    const { id: retryId } = (await failDraftRes.json()) as { id: number };
    await env.DB.prepare("UPDATE messages SET status = 'failed', error = 'Temp failure' WHERE id = ?").bind(retryId).run();
    const retryUpdate = await portalClient.request(
      'PUT',
      `/api/portal/mail/drafts/${retryId}`,
      {
        mailboxId: mbData[0].id,
        from: 'member@example.com',
        to: [{ name: 'Client', address: 'client@external.test' }],
        subject: 'Retryable draft updated',
        html: '<p>Updated body</p>',
      },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    expect(retryUpdate.status).toBe(200);
    // Sent & unified email logs endpoint tracks BOTH sent and received emails with direction filters
    const logsAllRes = await portalClient.request(
      'GET',
      '/api/portal/mail/logs?mailbox=all&direction=all',
      undefined,
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    expect(logsAllRes.status).toBe(200);
    const logsAllData = (await logsAllRes.json()) as { logs: Array<{ title: string; direction: string }>; counts: { all: number; sent: number; received: number } };
    expect(logsAllData.logs.find((l) => l.title === 'Logged Portal Send Title')?.direction).toBe('sent');

    // Deliver an inbound message to member@example.com, then verify it appears in Received logs & survives 16d auto-delete
    await deliver(email({ subject: 'Inbound Contract Inquiry', messageId: 'inbound-log@sender.test' }), {
      from: 'lead@sender.test',
      to: 'member@example.com',
    });
    const receivedOnlyRes = await portalClient.request(
      'GET',
      '/api/portal/mail/logs?mailbox=all&direction=received',
      undefined,
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    expect(receivedOnlyRes.status).toBe(200);
    const receivedOnlyData = (await receivedOnlyRes.json()) as { logs: Array<{ title: string; direction: string }>; counts: { all: number; sent: number; received: number } };
    expect(receivedOnlyData.logs.map((l) => `${l.direction}:${l.title}`)).toEqual(['received:Inbound Contract Inquiry']);
    expect(receivedOnlyData.counts).toMatchObject({ sent: 1, received: 1, all: 2 });

    // Age inbound thread > 16 days and purge: thread deletes while received title log stays saved permanently
    const memberInbox = await portalClient.request(
      'GET',
      '/api/portal/mail/threads?mailbox=all&view=inbox',
      undefined,
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    const inboundThreadId = ((await memberInbox.json()) as { threads: Array<{ id: number; subject: string }> }).threads.find((t) => t.subject === 'Inbound Contract Inquiry')!.id;
    const oldMs = Date.now() - (UNSTARRED_MAIL_RETENTION_DAYS + 2) * 24 * 60 * 60 * 1000;
    await env.DB.prepare('UPDATE threads SET last_message_at = ?, updated_at = ? WHERE id = ?').bind(oldMs, oldMs, inboundThreadId).run();
    await purgeExpiredRetention({ ...env } as never, 40, Date.now());

    const postPurgeLogsRes = await portalClient.request(
      'GET',
      '/api/portal/mail/logs?mailbox=all&direction=received&q=Contract',
      undefined,
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    const postPurgeLogs = (await postPurgeLogsRes.json()) as { logs: Array<{ title: string; direction: string; status: string; retentionDays: number }> };
    expect(postPurgeLogs.logs[0]).toMatchObject({
      title: 'Inbound Contract Inquiry',
      direction: 'received',
      status: 'auto_deleted',
      retentionDays: 16,
    });

    const retrySend = await portalClient.request(
      'POST',
      `/api/portal/mail/drafts/${retryId}/send`,
      {},
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'member@personal.test', name: 'Member User', scope: 'openinbox:mail' })}` },
    );
    expect(retrySend.status).toBe(200);
    expect(((await retrySend.json()) as { status: string }).status).toBe('sent');
  });

  it('handles ENCRYPTION_KEY whitespace/mismatch without blocking sending or admin recovery', async () => {
    const portalUserId = '33333333-3333-4333-8333-333333333333';
    const portalClient = new Client({
      PORTAL_SSO_PUBLIC_KEY: keys.publicPem,
      PORTAL_SSO_ISSUER: 'https://portal.example.test',
      PORTAL_SSO_AUDIENCE: 'codemo-openinbox',
      PORTAL_ORIGIN: 'https://portal.example.test',
    });

    // Provision member@example.com
    const domainsRes = await portalClient.request('GET', '/api/portal/admin/domains', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}`,
    });
    const domains = (await domainsRes.json()) as Array<{ id: number }>;
    await portalClient.request(
      'POST',
      '/api/portal/admin/mailboxes',
      { localPart: 'ops', domainId: domains[0].id, displayName: 'Ops Inbox', kind: 'personal', members: [] },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}` },
    );
    await portalClient.request(
      'PUT',
      `/api/portal/admin/users/${portalUserId}`,
      { portalUserId, email: 'ops@personal.test', name: 'Ops User', enabled: true, mailboxAddresses: ['ops@example.com'] },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}` },
    );

    // Tolerate accidental surrounding quotes & whitespace in ENCRYPTION_KEY
    const rawKey = 'secret-test-key-with-quotes-0123456789abcdef';
    const cipher = await encrypt({ ENCRYPTION_KEY: rawKey } as never, 'hello-quoted-key');
    expect(await decrypt({ ENCRYPTION_KEY: `  "${rawKey}"\n` } as never, cipher)).toBe('hello-quoted-key');

    // Simulate an older provider + R2 config encrypted under a lost ENCRYPTION_KEY
    const staleCipher = await encrypt({ ENCRYPTION_KEY: 'older-lost-key-0123456789abcdef0123456789abcdef' } as never, JSON.stringify({ apiKey: 're_stale_key' }));
    const staleR2 = await encrypt({ ENCRYPTION_KEY: 'older-lost-key-0123456789abcdef0123456789abcdef' } as never, JSON.stringify({ accountId: 'a', bucket: 'b', accessKeyId: 'AKIASTALE', secretAccessKey: 's' }));
    const providersRes = await portalClient.request('GET', '/api/portal/admin/providers', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}`,
    });
    const firstProviderId = ((await providersRes.json()) as Array<{ id: number }>)[0].id;
    await env.DB.prepare('UPDATE providers SET config = ?, is_default = 1, priority = 0 WHERE id = ?').bind(staleCipher, firstProviderId).run();
    await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('storage.r2', ?, 1), ('storage.mode', 'r2', 1)").bind(staleR2).run();

    // Admin providers & overview surface exact key errors instead of crashing 500
    const brokenListRes = await portalClient.request('GET', '/api/portal/admin/providers', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}`,
    });
    expect(brokenListRes.status).toBe(200);
    const brokenList = (await brokenListRes.json()) as Array<{ credentialsError: string | null }>;
    expect(brokenList[0].credentialsError).toMatch(/cannot be decrypted/i);

    const overviewRes = await portalClient.request('GET', '/api/portal/admin/overview', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}`,
    });
    expect(overviewRes.status).toBe(200);
    const overviewData = (await overviewRes.json()) as { encryption: { healthy: boolean; issues: Array<{ source: string }> } };
    expect(overviewData.encryption.healthy).toBe(false);
    expect(overviewData.encryption.issues.map((i) => i.source)).toEqual(expect.arrayContaining(['r2', 'provider']));

    // Add a healthy second provider in rotation: sending skips the stale provider and succeeds through #2, even with stale R2!
    await portalClient.request(
      'POST',
      '/api/portal/admin/providers',
      { type: 'resend', name: 'Fresh Resend #2', config: { apiKey: 're_fresh_working_key' }, priority: 1, isDefault: false },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}` },
    );

    const mbRes = await portalClient.request('GET', '/api/portal/mail/mailboxes', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'ops@personal.test', name: 'Ops User', scope: 'openinbox:mail' })}`,
    });
    const opsMailboxId = ((await mbRes.json()) as Array<{ id: number }>)[0].id;

    // send-limits does not throw 500 when r2Enc is stale
    const limitsRes = await portalClient.request('GET', '/api/portal/mail/send-limits', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'ops@personal.test', name: 'Ops User', scope: 'openinbox:mail' })}`,
    });
    expect(limitsRes.status).toBe(200);
    const limitsBody = (await limitsRes.json()) as { attachmentsEnabled: boolean; storageError: string | null };
    expect(limitsBody.attachmentsEnabled).toBe(false);
    expect(limitsBody.storageError).toMatch(/ENCRYPTION_KEY/i);

    const draftRes = await portalClient.request(
      'POST',
      '/api/portal/mail/drafts',
      { mailboxId: opsMailboxId, from: 'ops@example.com', to: [{ name: 'To', address: 'client@external.test' }], subject: 'Fallback rotation send', html: '<p>Hi</p>' },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'ops@personal.test', name: 'Ops User', scope: 'openinbox:mail' })}` },
    );
    const { id: opsDraftId } = (await draftRes.json()) as { id: number };
    const sendRes = await portalClient.request(
      'POST',
      `/api/portal/mail/drafts/${opsDraftId}/send`,
      {},
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'ops@personal.test', name: 'Ops User', scope: 'openinbox:mail' })}` },
    );
    expect(sendRes.status).toBe(200);
    expect(((await sendRes.json()) as { status: string }).status).toBe('sent');

    // Overwrite the stale provider key in-place without needing old key; auto-syncs domain verification
    const fixProviderRes = await portalClient.request(
      'PATCH',
      `/api/portal/admin/providers/${firstProviderId}`,
      { config: { apiKey: 're_replaced_key_1234' } },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}` },
    );
    expect(fixProviderRes.status).toBe(200);
    const fixProviderBody = (await fixProviderRes.json()) as { ok: boolean; domains: Array<{ name: string; status: string }> };
    expect(fixProviderBody.ok).toBe(true);
    expect(Array.isArray(fixProviderBody.domains)).toBe(true);

    // Explicit confirm endpoint verifies domain readiness (useful for restricted sending-only Resend keys)
    const confirmDomainRes = await portalClient.request(
      'POST',
      `/api/portal/admin/providers/${firstProviderId}/domains/${domains[0].id}/confirm`,
      undefined,
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}` },
    );
    expect(confirmDomainRes.status).toBe(200);
    expect(((await confirmDomainRes.json()) as { status: string }).status).toBe('verified');

    // Reset remaining unreadable R2 lock so instance encryption health recovers cleanly
    const resetRes = await portalClient.request('POST', '/api/portal/admin/encryption/reset-stale', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}`,
    });
    expect(resetRes.status).toBe(200);
    const cleanOverviewRes = await portalClient.request('GET', '/api/portal/admin/overview', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}`,
    });
    expect(((await cleanOverviewRes.json()) as { encryption: { healthy: boolean } }).encryption.healthy).toBe(true);

    // Restricted sending-only Resend key: legacy failed provider_domains row still allows sending,
    // and setup/check marks the domain verified cleanly without returning 400/502.
    await env.DB.prepare(
      "UPDATE provider_domains SET status = 'failed', last_error = 'Resend: This API key is restricted to only send emails' WHERE domain_id = ?",
    )
      .bind(domains[0].id)
      .run();

    const restrictedLimitsRes = await portalClient.request('GET', '/api/portal/mail/send-limits', undefined, {
      Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'ops@personal.test', name: 'Ops User', scope: 'openinbox:mail' })}`,
    });
    expect(restrictedLimitsRes.status).toBe(200);
    const restrictedLimits = (await restrictedLimitsRes.json()) as { mailboxes: Array<{ blockers: string[]; providerReady: boolean }> };
    expect(restrictedLimits.mailboxes[0].providerReady).toBe(true);
    expect(restrictedLimits.mailboxes[0].blockers).toEqual([]);

    const restrictedAddRes = await portalClient.request(
      'POST',
      '/api/portal/admin/providers',
      { type: 'resend', name: 'Resend Sending Only', config: { apiKey: 're_restricted_only_send' }, priority: 0, isDefault: false },
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}` },
    );
    expect(restrictedAddRes.status).toBe(200);
    const restrictedAddBody = (await restrictedAddRes.json()) as { id: number; domains: Array<{ domainId: number; status: string }> };
    expect(restrictedAddBody.domains[0].status).toBe('verified');

    const restrictedCheckRes = await portalClient.request(
      'POST',
      `/api/portal/admin/providers/${restrictedAddBody.id}/domains/${domains[0].id}/check`,
      undefined,
      { Authorization: `Bearer ${await signPortalJwt(keys.privateKey, { sub: portalUserId, email: 'admin@portal.test', name: 'Portal Admin', scope: 'openinbox:admin' })}` },
    );
    expect(restrictedCheckRes.status).toBe(200);
    expect(((await restrictedCheckRes.json()) as { status: string }).status).toBe('verified');
  });
});
