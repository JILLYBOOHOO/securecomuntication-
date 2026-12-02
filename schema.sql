-- Secure Communication Portal — PostgreSQL Schema (Neon)

CREATE TABLE IF NOT EXISTS secure_messages (
  id SERIAL PRIMARY KEY,
  recipient_email VARCHAR(255) NOT NULL,
  subject VARCHAR(255) NOT NULL,
  encrypted_secret TEXT NOT NULL,
  iv VARCHAR(64) NOT NULL,
  auth_tag VARCHAR(64) NOT NULL,
  invite_token VARCHAR(128),
  password_hash VARCHAR(255),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_secure_messages_expires_at
  ON secure_messages (expires_at);
