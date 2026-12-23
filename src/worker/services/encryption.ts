// Encryption health diagnostics, key rotation re-encryption, and recovery when ENCRYPTION_KEY changed.
import type { Env } from '../env';
import { all, run } from '../db/db';
import { loadSettings, saveSettings } from '../db/settings';
import { decrypt, encrypt, isEncryptionKeyError } from '../lib/crypto';
import { errorMessage, HttpError } from '../lib/errors';

export interface EncryptionIssue {
  source: 'settings' | 'cloudflare' | 'r2' | 'provider' | 'totp';
  id?: number;
  label: string;
  message: string;
}

export interface EncryptionDiagnostics {
  configured: boolean;
  rotationActive: boolean;
  healthy: boolean;
  issues: EncryptionIssue[];
}

async function canDecryptWithCurrentOrPrev(env: Env, value: string): Promise<string | null> {
  try {
    await decrypt(env, value);
    return null;
  } catch (err) {
    return isEncryptionKeyError(err) ? err.message : errorMessage(err);
  }
}

/**
 * Probes every encrypted credential store in D1 without mutating state or leaking secrets.
 */
export async function diagnoseEncryptionState(env: Env, db: D1Database): Promise<EncryptionDiagnostics> {
  const configured = Boolean(env.ENCRYPTION_KEY?.trim());
  const rotationActive = Boolean(env.ENCRYPTION_KEY_PREVIOUS?.trim());
  const issues: EncryptionIssue[] = [];
  const settings = await loadSettings(db, true);

  if (!configured) {
    issues.push({
      source: 'settings',
      label: 'Worker ENCRYPTION_KEY',
      message: 'ENCRYPTION_KEY secret is missing in Cloudflare Worker settings.',
    });
    return { configured, rotationActive, healthy: false, issues };
  }

  if (settings.keyCheck) {
    const err = await canDecryptWithCurrentOrPrev(env, settings.keyCheck);
    if (err) {
      issues.push({
        source: 'settings',
        label: 'Instance encryption verification',
        message: 'Worker ENCRYPTION_KEY no longer matches the key used when this instance was initialized.',
      });
    }
  }
  if (settings.cfTokenEnc) {
    const err = await canDecryptWithCurrentOrPrev(env, settings.cfTokenEnc);
    if (err) {
      issues.push({
        source: 'cloudflare',
        label: 'Cloudflare API token',
        message: err,
      });
    }
  }
  if (settings.r2Enc) {
    const err = await canDecryptWithCurrentOrPrev(env, settings.r2Enc);
    if (err) {
      issues.push({
        source: 'r2',
        label: 'R2 attachment storage credentials',
        message: err,
      });
    }
  }

  const providers = await all<{ id: number; name: string; type: string; config: string; webhook_secret: string | null }>(
    db,
    'SELECT id, name, type, config, webhook_secret FROM providers ORDER BY id',
  );
  for (const p of providers) {
    const err = await canDecryptWithCurrentOrPrev(env, p.config);
    if (err) {
      issues.push({
        source: 'provider',
        id: p.id,
        label: `${p.name} (${p.type})`,
        message: err,
      });
      continue;
    }
    if (p.webhook_secret) {
      const hookErr = await canDecryptWithCurrentOrPrev(env, p.webhook_secret);
      if (hookErr) {
        issues.push({
          source: 'provider',
          id: p.id,
          label: `${p.name} webhook secret`,
          message: hookErr,
        });
      }
    }
  }

  const totpUsers = await all<{ id: number; email: string; totp_secret: string }>(
    db,
    'SELECT id, email, totp_secret FROM users WHERE totp_secret IS NOT NULL',
  );
  for (const u of totpUsers) {
    const err = await canDecryptWithCurrentOrPrev(env, u.totp_secret);
    if (err) {
      issues.push({
        source: 'totp',
        id: u.id,
        label: `2FA secret for ${u.email}`,
        message: err,
      });
    }
  }

  return {
    configured,
    rotationActive,
    healthy: issues.length === 0,
    issues,
  };
}

/**
 * Re-encrypts every decryptable stored secret with the current ENCRYPTION_KEY.
 * When `ENCRYPTION_KEY_PREVIOUS` is set, migrates old secrets seamlessly.
 * Fails loudly if any secret cannot be decrypted by either key unless `skipUnreadable` is true.
 */
export async function reencryptAllSecrets(
  env: Env,
  db: D1Database,
  opts: { skipUnreadable?: boolean } = {},
): Promise<{ count: number; skipped: EncryptionIssue[] }> {
  if (!env.ENCRYPTION_KEY?.trim()) {
    throw new HttpError(409, 'encryption_key_missing', 'ENCRYPTION_KEY is not set in Cloudflare Worker settings.');
  }
  const skipped: EncryptionIssue[] = [];
  let count = 0;

  const providers = await all<{ id: number; name: string; type: string; config: string; webhook_secret: string | null }>(
    db,
    'SELECT id, name, type, config, webhook_secret FROM providers',
  );
  for (const p of providers) {
    try {
      const plainConfig = await decrypt(env, p.config);
      let nextHook: string | null = null;
      if (p.webhook_secret) {
        try {
          nextHook = await encrypt(env, await decrypt(env, p.webhook_secret));
        } catch (hookErr) {
          if (!opts.skipUnreadable || !isEncryptionKeyError(hookErr)) throw hookErr;
          skipped.push({ source: 'provider', id: p.id, label: `${p.name} webhook secret`, message: errorMessage(hookErr) });
        }
      }
      await run(
        db,
        'UPDATE providers SET config = ?, webhook_secret = ? WHERE id = ?',
        await encrypt(env, plainConfig),
        nextHook,
        p.id,
      );
      count++;
    } catch (err) {
      if (!opts.skipUnreadable || !isEncryptionKeyError(err)) throw err;
      skipped.push({ source: 'provider', id: p.id, label: `${p.name} (${p.type})`, message: errorMessage(err) });
    }
  }

  const users = await all<{ id: number; email: string; totp_secret: string }>(
    db,
    'SELECT id, email, totp_secret FROM users WHERE totp_secret IS NOT NULL',
  );
  for (const u of users) {
    try {
      await run(db, 'UPDATE users SET totp_secret = ? WHERE id = ?', await encrypt(env, await decrypt(env, u.totp_secret)), u.id);
      count++;
    } catch (err) {
      if (!opts.skipUnreadable || !isEncryptionKeyError(err)) throw err;
      skipped.push({ source: 'totp', id: u.id, label: `2FA secret for ${u.email}`, message: errorMessage(err) });
    }
  }

  const s = await loadSettings(db, true);
  let nextCfToken = s.cfTokenEnc;
  if (s.cfTokenEnc) {
    try {
      nextCfToken = await encrypt(env, await decrypt(env, s.cfTokenEnc));
    } catch (err) {
      if (!opts.skipUnreadable || !isEncryptionKeyError(err)) throw err;
      skipped.push({ source: 'cloudflare', label: 'Cloudflare API token', message: errorMessage(err) });
      nextCfToken = s.cfTokenEnc;
    }
  }

  let nextR2Enc = s.r2Enc;
  if (s.r2Enc) {
    try {
      nextR2Enc = await encrypt(env, await decrypt(env, s.r2Enc));
    } catch (err) {
      if (!opts.skipUnreadable || !isEncryptionKeyError(err)) throw err;
      skipped.push({ source: 'r2', label: 'R2 attachment storage credentials', message: errorMessage(err) });
      nextR2Enc = s.r2Enc;
    }
  }

  await saveSettings(db, {
    cfTokenEnc: nextCfToken,
    r2Enc: nextR2Enc,
    keyCheck: await encrypt(env, 'openinbox'),
  });

  return { count, skipped };
}

/**
 * Clears ONLY stored credential blobs that cannot be decrypted by either ENCRYPTION_KEY or
 * ENCRYPTION_KEY_PREVIOUS, refreshes keyCheck under the current key, and marks affected providers
 * cleanly so the admin can re-enter API keys / tokens without crashing the dashboard or mailer.
 */
export async function resetUnreadableSecrets(
  env: Env,
  db: D1Database,
): Promise<{ cleared: string[] }> {
  if (!env.ENCRYPTION_KEY?.trim()) {
    throw new HttpError(409, 'encryption_key_missing', 'ENCRYPTION_KEY is not set in Cloudflare Worker settings.');
  }
  const cleared: string[] = [];
  const s = await loadSettings(db, true);
  const settingsPatch: Partial<typeof s> = {};

  if (s.cfTokenEnc && (await canDecryptWithCurrentOrPrev(env, s.cfTokenEnc))) {
    settingsPatch.cfTokenEnc = null;
    cleared.push('Cloudflare API token');
  }
  if (s.r2Enc && (await canDecryptWithCurrentOrPrev(env, s.r2Enc))) {
    settingsPatch.r2Enc = null;
    if (s.storageMode === 'r2') settingsPatch.storageMode = 'text';
    cleared.push('R2 storage credentials (reverted attachment mode to text until re-entered)');
  }
  if (s.keyCheck && (await canDecryptWithCurrentOrPrev(env, s.keyCheck))) {
    settingsPatch.keyCheck = await encrypt(env, 'openinbox');
    settingsPatch.keyGeneratedAt = null;
    cleared.push('Instance encryption keyCheck');
  } else if (!s.keyCheck) {
    settingsPatch.keyCheck = await encrypt(env, 'openinbox');
  }
  if (Object.keys(settingsPatch).length > 0) {
    await saveSettings(db, settingsPatch);
  }

  const providers = await all<{ id: number; name: string; type: string; config: string; webhook_secret: string | null }>(
    db,
    'SELECT id, name, type, config, webhook_secret FROM providers',
  );
  for (const p of providers) {
    const cfgErr = await canDecryptWithCurrentOrPrev(env, p.config);
    if (cfgErr) {
      const domainUse = await all<{ domain_id: number }>(db, 'SELECT id AS domain_id FROM domains WHERE provider_id = ?', p.id);
      if (domainUse.length > 0) {
        await run(db, 'UPDATE domains SET provider_id = NULL WHERE provider_id = ?', p.id);
      }
      await run(db, 'DELETE FROM providers WHERE id = ?', p.id);
      cleared.push(`Provider ${p.name} (${p.type})`);
      continue;
    }
    if (p.webhook_secret && (await canDecryptWithCurrentOrPrev(env, p.webhook_secret))) {
      await run(db, 'UPDATE providers SET webhook_secret = NULL, webhook_id = NULL WHERE id = ?', p.id);
      cleared.push(`Webhook secret for ${p.name}`);
    }
  }

  const totpUsers = await all<{ id: number; email: string; totp_secret: string }>(
    db,
    'SELECT id, email, totp_secret FROM users WHERE totp_secret IS NOT NULL',
  );
  for (const u of totpUsers) {
    if (await canDecryptWithCurrentOrPrev(env, u.totp_secret)) {
      await run(db, 'UPDATE users SET totp_secret = NULL, totp_enabled = 0, recovery_codes = NULL WHERE id = ?', u.id);
      cleared.push(`Unreadable 2FA config for ${u.email}`);
    }
  }

  return { cleared };
}
