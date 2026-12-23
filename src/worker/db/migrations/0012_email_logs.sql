-- Unified permanent title log for ALL emails (both sent and received).
-- Message bodies and attachments auto-delete after 16d (unstarred received) or 30d (unstarred sent),
-- while every subject/title, direction label ('in' | 'out'), and routing record remains tracked.
CREATE TABLE IF NOT EXISTS email_logs (
  id INTEGER PRIMARY KEY,
  mailbox_id INTEGER NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
  thread_id INTEGER,
  message_id INTEGER UNIQUE,
  direction TEXT NOT NULL CHECK (direction IN ('in', 'out')),
  title TEXT NOT NULL DEFAULT '(No subject)',
  from_addr TEXT NOT NULL DEFAULT '',
  to_addrs TEXT NOT NULL DEFAULT '[]',
  cc_addrs TEXT NOT NULL DEFAULT '[]',
  logged_at INTEGER NOT NULL,
  purged_at INTEGER,
  retention_days INTEGER NOT NULL DEFAULT 16,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'auto_deleted', 'deleted')),
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS email_logs_mailbox_direction_time
  ON email_logs (mailbox_id, direction, logged_at DESC);

-- Preserve any rows already tracked by 0011_sent_email_logs.
INSERT OR IGNORE INTO email_logs
  (id, mailbox_id, thread_id, message_id, direction, title, from_addr, to_addrs, cc_addrs, logged_at, purged_at, retention_days, status, created_at)
SELECT
  id,
  mailbox_id,
  thread_id,
  message_id,
  'out',
  title,
  from_addr,
  to_addrs,
  cc_addrs,
  sent_at,
  purged_at,
  retention_days,
  status,
  created_at
FROM sent_email_logs;
