// src/config/database.js
// ─────────────────────────────────────────────────────────────────────────────
// PostgreSQL connection pool — SevenAuthenticator
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

require('dotenv').config();
const { Pool } = require('pg');

const pool = new Pool({
  host:     process.env.DB_HOST     || 'localhost',
  port:     parseInt(process.env.DB_PORT || '5432'),
  database: process.env.DB_NAME     || 'seven_auth',
  user:     process.env.DB_USER     || 'postgres',
  password: process.env.DB_PASSWORD || '',
  // Keep at most 10 idle connections; kill them after 30 s of inactivity
  max: 10,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
});

pool.on('error', (err) => {
  console.error('[DB] Unexpected error on idle client:', err.message);
});

/**
 * Run a parameterised query against the pool.
 * @param {string} text   - SQL statement
 * @param {any[]}  params - Positional parameters ($1, $2, …)
 */
async function query(text, params = []) {
  const start = Date.now();
  const result = await pool.query(text, params);
  const duration = Date.now() - start;

  if (process.env.NODE_ENV !== 'production') {
    console.debug(`[DB] query="${text.slice(0, 80)}" rows=${result.rowCount} duration=${duration}ms`);
  }

  return result;
}

/**
 * Borrow a client from the pool for manual transaction control.
 * Always call client.release() in a finally block.
 */
async function getClient() {
  return pool.connect();
}

module.exports = { query, getClient, pool };
