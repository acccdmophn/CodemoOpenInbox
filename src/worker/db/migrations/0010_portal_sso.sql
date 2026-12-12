-- Optional Codemo Portal federation. Existing standalone users keep their local login.
ALTER TABLE users ADD COLUMN portal_user_id TEXT;
ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'
  CHECK (auth_source IN ('local', 'portal'));
CREATE UNIQUE INDEX users_portal_user_id ON users (portal_user_id) WHERE portal_user_id IS NOT NULL;

-- Records short-lived launch assertions so they can be used only once.
CREATE TABLE portal_sso_jtis (
  jti TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER NOT NULL
);
CREATE INDEX portal_sso_jtis_expiry ON portal_sso_jtis (expires_at);

-- Absolute expiry is only set for federated sessions. Local owner sessions keep their current
-- sliding 30-day behavior; Portal sessions are capped at 12 hours even when actively used.
ALTER TABLE sessions ADD COLUMN absolute_expires_at INTEGER;
