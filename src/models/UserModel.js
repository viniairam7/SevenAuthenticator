// src/models/UserModel.js
// ─────────────────────────────────────────────────────────────────────────────
// Data-access layer for the "users" table.
// All SQL lives here — services stay free of raw queries.
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

const db = require('../config/database');

class UserModel {
  /**
   * Find a user by their email address (case-insensitive).
   * @param {string} email
   * @returns {Promise<object|null>}
   */
  static async findByEmail(email) {
    const { rows } = await db.query(
      'SELECT * FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1',
      [email]
    );
    return rows[0] ?? null;
  }

  /**
   * Find a user by their UUID primary key.
   * @param {string} id
   * @returns {Promise<object|null>}
   */
  static async findById(id) {
    const { rows } = await db.query(
      'SELECT id, email, created_at, updated_at FROM users WHERE id = $1 LIMIT 1',
      [id]
    );
    return rows[0] ?? null;
  }

  /**
   * Insert a new user record.
   * @param {string} email
   * @param {string} hashedPassword  - bcrypt hash (never store plaintext)
   * @returns {Promise<object>}       - The created user row (no password field)
   */
  static async create(email, hashedPassword) {
    const { rows } = await db.query(
      `INSERT INTO users (email, password)
       VALUES ($1, $2)
       RETURNING id, email, created_at`,
      [email.toLowerCase().trim(), hashedPassword]
    );
    return rows[0];
  }
}

module.exports = UserModel;
