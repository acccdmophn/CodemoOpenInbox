// WebCrypto helpers: AES-GCM for stored credentials (keyed by ENCRYPTION_KEY), hashing, tokens.
import type { Env } from '../env';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toBase64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromBase64(input: string): Uint8Array {
  const bin = atob(input.replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(input: string): Uint8Array {
  const text = input.replace(/=+$/, '');
  return fromBase64(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4));
}

export function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function randomToken(bytes = 32): string {
  return toBase64Url(randomBytes(bytes));
}

export function hex(bytes: ArrayBuffer | Uint8Array): string {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === 'string' ? encoder.encode(data) : data;
  return hex(await crypto.subtle.digest('SHA-256', bytes));
}

// Constant-time comparison. Hashing first makes the lengths equal, so length leaks nothing.
export async function safeEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(a)),
    crypto.subtle.digest('SHA-256', encoder.encode(b)),
  ]);
  const x = new Uint8Array(ha);
  const y = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

const keyCache = new Map<string, Promise<CryptoKey>>();

// HKDF turns any ENCRYPTION_KEY string into a 256-bit AES-GCM key.
function aesKey(secret: string): Promise<CryptoKey> {
  let key = keyCache.get(secret);
  if (!key) {
    key = (async () => {
      const base = await crypto.subtle.importKey('raw', encoder.encode(secret), 'HKDF', false, ['deriveKey']);
      return crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: encoder.encode('openinbox'), info: encoder.encode('openinbox credentials v1') },
        base,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
    })();
    keyCache.set(secret, key);
  }
  return key;
}

export class EncryptionKeyError extends Error {}

export function isEncryptionKeyError(err: unknown): err is EncryptionKeyError {
  return err instanceof EncryptionKeyError || (err instanceof Error && /Stored credentials cannot be decrypted|ENCRYPTION_KEY is not set/i.test(err.message));
}

function keyCandidates(raw?: string): string[] {
  if (!raw) return [];
  const trimmed = raw.trim();
  const unquoted = trimmed.replace(/^["']|["']$/g, '').trim();
  return [...new Set([unquoted, trimmed, raw].filter(Boolean))];
}

function currentSecret(env: Env): string {
  const candidates = keyCandidates(env.ENCRYPTION_KEY);
  if (!candidates.length) throw new EncryptionKeyError('ENCRYPTION_KEY is not set.');
  return candidates[0];
}

// Output format: "v1.<iv>.<ciphertext>", both base64url.
export async function encrypt(env: Env, plaintext: string): Promise<string> {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(currentSecret(env)), encoder.encode(plaintext));
  return `v1.${toBase64Url(iv)}.${toBase64Url(new Uint8Array(ct))}`;
}

// Tries ENCRYPTION_KEY, then ENCRYPTION_KEY_PREVIOUS (tolerating pasted whitespace or quotes).
export async function decrypt(env: Env, payload: string): Promise<string> {
  const [version, ivText, ctText] = payload.split('.');
  if (version !== 'v1' || !ivText || !ctText) throw new EncryptionKeyError('Unknown encrypted value format.');
  const current = keyCandidates(env.ENCRYPTION_KEY);
  if (!current.length) throw new EncryptionKeyError('ENCRYPTION_KEY is not set.');
  const secrets = [...new Set([...current, ...keyCandidates(env.ENCRYPTION_KEY_PREVIOUS)])];
  for (const secret of secrets) {
    try {
      const pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: fromBase64Url(ivText) },
        await aesKey(secret),
        fromBase64Url(ctText),
      );
      return decoder.decode(pt);
    } catch {
      // try the next key
    }
  }
  throw new EncryptionKeyError('Stored credentials cannot be decrypted. Was ENCRYPTION_KEY changed?');
}

export async function decryptJsonOptional<T>(
  env: Env,
  payload: string | null | undefined,
): Promise<{ ok: true; value: T | null } | { ok: false; error: string }> {
  if (!payload) return { ok: true, value: null };
  try {
    return { ok: true, value: JSON.parse(await decrypt(env, payload)) as T };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Stored credentials cannot be decrypted. Was ENCRYPTION_KEY changed?',
    };
  }
}

export async function encryptJson(env: Env, value: unknown): Promise<string> {
  return encrypt(env, JSON.stringify(value));
}

export async function decryptJson<T>(env: Env, payload: string): Promise<T> {
  return JSON.parse(await decrypt(env, payload)) as T;
}

export async function hmacSha256(key: Uint8Array | string, data: string | Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey(
    'raw',
    typeof key === 'string' ? encoder.encode(key) : key,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, typeof data === 'string' ? encoder.encode(data) : data));
}

export interface PortalAssertion {
  iss: string;
  aud: string | string[];
  sub: string;
  iat: number;
  exp: number;
  jti: string;
  scope: string;
  email: string;
  name: string;
}

function pemBytes(pem: string): Uint8Array {
  const normalized = pem.trim().replace(/^"|"$/g, '').replace(/\\n/g, '\n');
  const body = normalized.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g, '');
  const binary = atob(body);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function decodeJsonSegment(segment: string): Record<string, unknown> {
  const bytes = fromBase64Url(segment);
  const value: unknown = JSON.parse(decoder.decode(bytes));
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid assertion payload.');
  return value as Record<string, unknown>;
}

// Verify a compact ES256 JWS using WebCrypto, which is available in Workers. The verifier is
// intentionally strict: no algorithm negotiation, key URLs, critical extensions, or unverified
// authorization claims are accepted.
function normalizeConfiguredUrl(raw: string): string {
  const cleaned = raw.trim().replace(/^"|"$/g, '');
  try {
    return new URL(cleaned).origin;
  } catch {
    return cleaned.replace(/\/+$/, '');
  }
}

export async function verifyPortalAssertion(env: Env, token: string, expectedScope = 'openinbox:login'): Promise<PortalAssertion> {
  if (!env.PORTAL_SSO_PUBLIC_KEY || !env.PORTAL_SSO_ISSUER || !env.PORTAL_SSO_AUDIENCE) {
    throw new Error('Portal sign-in is not configured.');
  }
  if (token.length > 8192) throw new Error('Invalid assertion.');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Invalid assertion.');
  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  const header = decodeJsonSegment(encodedHeader);
  if (header.alg !== 'ES256' || header.typ !== 'JWT' || header.crit !== undefined || header.jku !== undefined || header.x5u !== undefined) {
    throw new Error('Invalid assertion header.');
  }
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey('spki', pemBytes(env.PORTAL_SSO_PUBLIC_KEY), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  } catch {
    throw new Error('Worker PORTAL_SSO_PUBLIC_KEY is invalid.');
  }
  const valid = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    fromBase64Url(encodedSignature),
    encoder.encode(`${encodedHeader}.${encodedPayload}`),
  );
  if (!valid) throw new Error('Invalid assertion signature.');

  const p = decodeJsonSegment(encodedPayload);
  const now = Math.floor(Date.now() / 1000);
  const expectedIssuer = normalizeConfiguredUrl(env.PORTAL_SSO_ISSUER);
  const expectedAudience = env.PORTAL_SSO_AUDIENCE.trim().replace(/^"|"$/g, '');
  const audience = Array.isArray(p.aud) ? p.aud : [p.aud];
  if (typeof p.iss !== 'string' || normalizeConfiguredUrl(p.iss) !== expectedIssuer || !audience.includes(expectedAudience)) {
    throw new Error('Invalid assertion issuer or audience.');
  }
  if (typeof p.iat !== 'number' || typeof p.exp !== 'number' || p.iat > now + 30 || p.exp <= now || p.exp - p.iat > 60) throw new Error('Expired or invalid assertion.');
  if (typeof p.sub !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(p.sub)) throw new Error('Invalid assertion subject.');
  if (typeof p.jti !== 'string' || !/^[A-Za-z0-9_-]{20,100}$/.test(p.jti)) throw new Error('Invalid assertion identifier.');
  if (p.scope !== expectedScope || typeof p.email !== 'string' || p.email.length > 320 || typeof p.name !== 'string' || p.name.length > 120) throw new Error('Invalid assertion claims.');
  return p as unknown as PortalAssertion;
}

export function portalAssertionErrorMessage(err: unknown, actor: 'administrator' | 'mail' = 'administrator'): string {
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
  return actor === 'administrator'
    ? 'The Portal administrator assertion is expired or invalid.'
    : 'The Portal mail assertion is expired or invalid.';
}
