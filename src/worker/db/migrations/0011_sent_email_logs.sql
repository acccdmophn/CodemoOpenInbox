-- Permanent title-only log for outgoing mail. Sent message bodies and attachments auto-delete
-- after 30 days (unless starred), while their subject/title and routing metadata remain tracked.
CREATE TABLE IF NOT EXISTS sent_email_logs (
  id INTEGER PRIMARY KEY,
  mailbox_id INTEGER NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
  thread_id INTEGER,
  message_id INTEGER UNIQUE,
  title TEXT NOT NULL DEFAULT '(No subject)',
  from_addr TEXT NOT NULL DEFAULT '',
  to_addrs TEXT NOT NULL DEFAULT '[]',
  cc_addrs TEXT NOT NULL DEFAULT '[]',
  sent_at INTEGER NOT NULL,
  purged_at INTEGER,
  retention_days INTEGER NOT NULL DEFAULT 30,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'auto_deleted', 'deleted')),
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS sent_email_logs_mailbox_sent
  ON sent_email_logs (mailbox_id, sent_at DESC);
