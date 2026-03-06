// src/server.js
// ─────────────────────────────────────────────────────────────────────────────
// SevenAuthenticator — Entry point
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

require('dotenv').config();
const app = require('./app');
const { pool } = require('./config/database');

const PORT = parseInt(process.env.PORT || '3000');

async function start() {
  // Verify DB connectivity before accepting traffic
  try {
    await pool.query('SELECT 1');
    console.log('✅  Database connection — OK');
  } catch (err) {
    console.error('❌  Could not connect to the database:', err.message);
    process.exit(1);
  }

  const server = app.listen(PORT, () => {
    console.log(`\n🔐 SevenAuthenticator running on http://localhost:${PORT}`);
    console.log(`   ENV : ${process.env.NODE_ENV || 'development'}`);
    console.log(`   Time: ${new Date().toISOString()}\n`);
  });

  // ── Graceful shutdown ──────────────────────────────────────────────────────
  const shutdown = async (signal) => {
    console.log(`\n[${signal}] Shutting down gracefully…`);
    server.close(async () => {
      await pool.end();
      console.log('Database pool closed. Bye! 👋');
      process.exit(0);
    });
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT',  () => shutdown('SIGINT'));
}

start();
