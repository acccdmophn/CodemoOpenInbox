// D1-backed sessions. The cookie holds a random token; D1 stores only its SHA-256, so a database
// leak doesn't hand out live sessions.
import type { Context } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import type { AppBindings, SessionInfo, SessionUser } from '../types';
import { randomToken, sha256Hex } from '../lib/crypto';
import { DAY, MINUTE } from '../lib/time';
import { parseJson } from '../lib/json';
import type { Role } from '../../shared/constants';

export const SESSION_COOKIE = 'oi_session';
export const CSRF_COOKIE = 'oi_csrf';
const SESSION_DAYS = 30;

interface SessionRow {
  id: string;
  user_id: number;
  mfa_pending: number;
  expires_at: number;
  last_seen_at: number;
  email: string;
  name: string;
  role: Role;
  status: string;
  must_change_password: number;
  totp_enabled: number;
  preferences: string;
  absolute_expires_at: number | null;
  auth_source: 'local' | 'portal';
  portal_user_id: string | null;
}

const PORTAL_STATUS_CACHE_MS = 15_000;
const PORTAL_INTROSPECTION_TIMEOUT_MS = 10_000;
const portalStatusCache = new Map<string, { allowed: boolean; mailboxAddresses: string[]; checkedAt: number }>();

async function postPortalIntrospection(
  url: string,
  secret: string,
  userId: string,
): Promise<{ response?: Response; reason?: string; detail?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort('introspection_timeout'), PORTAL_INTROSPECTION_TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'User-Agent': 'CodemoOpenInbox-Worker/1.0',
        'X-OpenInbox-Introspection': secret,
      },
      body: JSON.stringify({ userId }),
      redirect: 'manual',
      signal: controller.signal,
    });
    if (response.status >= 300 && response.status < 400) {
      return { reason: 'introspection_redirect', detail: `HTTP ${response.status} redirect from ${new URL(url).hostname}` };
    }
    return { response };
  } catch (err) {
    let host: string;
    try {
      host = new URL(url).hostname;
    } catch {
      host = 'invalid-url';
    }
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    return { reason: 'introspection_unreachable', detail: `${detail} (${host})` };
  } finally {
    clearTimeout(timer);
  }
}

export async function inspectPortalAccountAccess(
  c: Context<AppBindings>,
  userId: string,
  forceRefresh = false,
): Promise<{ allowed: boolean; reason?: string; detail?: string }> {
  const cached = portalStatusCache.get(userId);
  if (!forceRefresh && cached && Date.now() - cached.checkedAt < PORTAL_STATUS_CACHE_MS) {
    if (!cached.allowed) return { allowed: false, reason: 'portal_denied' };
    const matched = await assignmentsMatch(c.env.DB, userId, cached.mailboxAddresses);
    return matched ? { allowed: true } : { allowed: false, reason: 'mailbox_mismatch' };
  }
  const url = (c.env.PORTAL_INTROSPECTION_URL ?? '').trim().replace(/^"|"$/g, '');
  const secret = (c.env.PORTAL_INTROSPECTION_SECRET ?? '').trim().replace(/^"|"$/g, '');
  if (!url || !secret) return { allowed: false, reason: 'introspection_unconfigured' };
  let allowed: boolean;
  let mailboxAddresses: string[] = [];
  let attempt = await postPortalIntrospection(url, secret, userId);
  if (!attempt.response && attempt.reason === 'introspection_unreachable') {
    await new Promise((resolve) => setTimeout(resolve, 150));
    attempt = await postPortalIntrospection(url, secret, userId);
  }
  if (!attempt.response) {
    return { allowed: false, reason: attempt.reason ?? 'introspection_unreachable', detail: attempt.detail };
  }
  const response = attempt.response;
  if (!response.ok) return { allowed: false, reason: `introspection_http_${response.status}` }; // Fail closed if the Portal cannot confirm access.
  try {
    const result = await response.json() as { allowed?: unknown; mailboxAddresses?: unknown };
    if (Array.isArray(result.mailboxAddresses) && result.mailboxAddresses.every((address) => typeof address === 'string')) {
      mailboxAddresses = (result.mailboxAddresses as string[]).map((address) => address.toLowerCase()).sort();
      allowed = result.allowed === true && mailboxAddresses.length > 0;
    } else {
      allowed = false;
    }
  } catch {
    return { allowed: false, reason: 'introspection_invalid_json' };
  }
  if (portalStatusCache.size > 1000) {
    for (const [key, value] of portalStatusCache) if (Date.now() - value.checkedAt >= PORTAL_STATUS_CACHE_MS) portalStatusCache.delete(key);
  }
  portalStatusCache.set(userId, { allowed, mailboxAddresses, checkedAt: Date.now() });
  if (!allowed) return { allowed: false, reason: 'portal_denied' };
  const matched = await assignmentsMatch(c.env.DB, userId, mailboxAddresses);
  return matched ? { allowed: true } : { allowed: false, reason: 'mailbox_mismatch' };
}

export async function portalAccountAllowed(c: Context<AppBindings>, userId: string, forceRefresh = false): Promise<boolean> {
  const result = await inspectPortalAccountAccess(c, userId, forceRefresh);
  return result.allowed;
}

async function assignmentsMatch(db: D1Database, portalUserId: string, expected: string[]): Promise<boolean> {
  const user = await db.prepare('SELECT id FROM users WHERE portal_user_id = ? AND auth_source = \'portal\'').bind(portalUserId).first<{ id: number }>();
  if (!user) return false;
  const result = await db.prepare(
    'SELECT lower(m.address) AS address FROM mailbox_members mm JOIN mailboxes m ON m.id = mm.mailbox_id WHERE mm.user_id = ? ORDER BY lower(m.address)',
  ).bind(user.id).all<{ address: string }>();
  const current = result.results.map((row) => row.address.toLowerCase()).sort();
  return current.length === expected.length && current.every((address, index) => address === expected[index]);
}

function secure(c: Context): boolean {
  return new URL(c.req.url).protocol === 'https:';
}

export async function createSession(c: Context<AppBindings>, userId: number, mfaPending = false, absoluteExpiresAt: number | null = null): Promise<void> {
  const token = randomToken(32);
  const id = await sha256Hex(token);
  const now = Date.now();
  const expiresAt = Math.min(now + SESSION_DAYS * DAY, absoluteExpiresAt ?? Number.MAX_SAFE_INTEGER);
  await c.env.DB.prepare(
    'INSERT INTO sessions (id, user_id, csrf, mfa_pending, ip, user_agent, created_at, last_seen_at, expires_at, absolute_expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  )
    .bind(
      id,
      userId,
      randomToken(16),
      mfaPending ? 1 : 0,
      c.req.header('cf-connecting-ip') ?? null,
      (c.req.header('user-agent') ?? '').slice(0, 300),
      now,
      now,
      expiresAt,
      absoluteExpiresAt,
    )
    .run();
  setCookie(c, SESSION_COOKIE, token, {
    httpOnly: true,
    secure: secure(c),
    sameSite: 'Lax',
    path: '/',
    maxAge: Math.max(0, Math.floor((expiresAt - now) / 1000)),
  });
  // Mint/synchronize the CSRF cookie whenever a browser session begins so immediate mutations
  // never fail with a missing or stale session token.
  ensureCsrfCookie(c);
}

export async function loadSession(c: Context<AppBindings>): Promise<{ user: SessionUser; session: SessionInfo } | null> {
  const token = getCookie(c, SESSION_COOKIE);
  if (!token || token.length > 100) return null;
  const id = await sha256Hex(token);
  const row = await c.env.DB.prepare(
    `SELECT s.id, s.user_id, s.mfa_pending, s.expires_at, s.last_seen_at, s.absolute_expires_at, u.email, u.name, u.role, u.status, u.auth_source, u.portal_user_id,
            u.must_change_password, u.totp_enabled, u.preferences
       FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`,
  )
    .bind(id)
    .first<SessionRow>();
  const now = Date.now();
  if (!row || row.expires_at < now || (row.absolute_expires_at !== null && row.absolute_expires_at < now) || row.status !== 'active') return null;
  // Direct browser sessions on the Worker are blocked for Portal-managed accounts to reduce
  // credential/cookie surface; Portal members read & send exclusively via signed Portal API calls.
  if (row.auth_source === 'portal') {
    await c.env.DB.prepare('DELETE FROM sessions WHERE id = ?').bind(id).run();
    return null;
  }
  // Sliding expiry, written at most every 10 minutes to spare D1's daily write budget.
  if (now - row.last_seen_at > 10 * MINUTE) {
    c.executionCtx.waitUntil(
      c.env.DB.prepare('UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id = ?')
        .bind(now, Math.min(now + SESSION_DAYS * DAY, row.absolute_expires_at ?? Number.MAX_SAFE_INTEGER), id)
        .run()
        .catch(() => undefined),
    );
  }
  return {
    session: { id: row.id, mfaPending: !!row.mfa_pending },
    user: {
      id: row.user_id,
      email: row.email,
      name: row.name,
      role: row.role,
      mustChangePassword: !!row.must_change_password,
      totpEnabled: !!row.totp_enabled,
      preferences: parseJson(row.preferences, {}),
      authSource: row.auth_source,
      portalUserId: row.portal_user_id,
    },
  };
}

export async function destroySession(c: Context<AppBindings>): Promise<void> {
  const session = c.get('session');
  if (session) await c.env.DB.prepare('DELETE FROM sessions WHERE id = ?').bind(session.id).run();
  deleteCookie(c, SESSION_COOKIE, { path: '/' });
}

export function ensureCsrfCookie(c: Context<AppBindings>): string {
  let token = getCookie(c, CSRF_COOKIE);
  if (!token || token.length < 16 || token.length > 100) {
    token = randomToken(18);
    // Readable by same-origin JS (double-submit pattern); Lax matches oi_session on top-level navigation.
    setCookie(c, CSRF_COOKIE, token, { httpOnly: false, secure: secure(c), sameSite: 'Lax', path: '/', maxAge: 365 * 86_400 });
  }
  return token;
}
