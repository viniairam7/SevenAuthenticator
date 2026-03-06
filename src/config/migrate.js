// src/config/migrate.js
// ─────────────────────────────────────────────────────────────────────────────
// Run once to create the schema: `npm run migrate`
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

require('dotenv').config();
const { query, pool } = require('./database');

// ─── DDL ─────────────────────────────────────────────────────────────────────

const CREATE_USERS_TABLE = `
  CREATE TABLE IF NOT EXISTS users (
    id          UUID          PRIMARY KEY DEFAULT gen_random_uuid(),
    email       VARCHAR(255)  NOT NULL UNIQUE,
    password    VARCHAR(255)  NOT NULL,          -- bcrypt hash
    created_at  TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ   NOT NULL DEFAULT NOW()
  );
`;

// Partial index: speeds up look-ups on non-expired tokens
const CREATE_REFRESH_TOKENS_TABLE = `
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id          UUID          PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID          NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token       TEXT          NOT NULL UNIQUE,   -- opaque UUID token value
    expires_at  TIMESTAMPTZ   NOT NULL,
    created_at  TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    revoked     BOOLEAN       NOT NULL DEFAULT FALSE
  );

  CREATE INDEX IF NOT EXISTS idx_refresh_tokens_token
    ON refresh_tokens(token)
    WHERE revoked = FALSE;

  CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id
    ON refresh_tokens(user_id);
`;

const CREATE_UPDATED_AT_FUNCTION = `
  CREATE OR REPLACE FUNCTION update_updated_at_column()
  RETURNS TRIGGER AS $$
  BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
  END;
  $$ language 'plpgsql';
`;

const CREATE_UPDATED_AT_TRIGGER = `
  DROP TRIGGER IF EXISTS set_users_updated_at ON users;
  CREATE TRIGGER set_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE PROCEDURE update_updated_at_column();
`;

// ─── Runner ──────────────────────────────────────────────────────────────────

async function migrate() {
  console.log('🔄 Running SevenAuthenticator migrations…\n');

  try {
    await query(CREATE_USERS_TABLE);
    console.log('✅  Table "users" — OK');

    await query(CREATE_REFRESH_TOKENS_TABLE);
    console.log('✅  Table "refresh_tokens" + indexes — OK');

    await query(CREATE_UPDATED_AT_FUNCTION);
    await query(CREATE_UPDATED_AT_TRIGGER);
    console.log('✅  Trigger "set_users_updated_at" — OK');

    console.log('\n🎉 All migrations completed successfully!');
  } catch (err) {
    console.error('\n❌ Migration failed:', err.message);
    process.exit(1);
  } finally {
    await pool.end();
  }
}

migrate();
