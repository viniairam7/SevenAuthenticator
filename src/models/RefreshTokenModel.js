// src/models/RefreshTokenModel.js
// ─────────────────────────────────────────────────────────────────────────────
// Data-access layer for the "refresh_tokens" table.
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

const db = require('../config/database');

class RefreshTokenModel {
  /**
   * Persist a new refresh token for a given user.
   * @param {string} userId
   * @param {string} token       - Opaque UUID token string
   * @param {Date}   expiresAt
   * @returns {Promise<object>}
   */
  static async create(userId, token, expiresAt) {
    const { rows } = await db.query(
      `INSERT INTO refresh_tokens (user_id, token, expires_at)
       VALUES ($1, $2, $3)
       RETURNING *`,
      [userId, token, expiresAt]
    );
    return rows[0];
  }

  /**
   * Look up a token row that:
   *   - matches the token string
   *   - has NOT been revoked
   *   - has NOT expired
   *
   * This is the critical validation query — called on every /api/refresh request.
   * @param {string} token
   * @returns {Promise<object|null>}
   */
  static async findValid(token) {
    const { rows } = await db.query(
      `SELECT * FROM refresh_tokens
       WHERE token      = $1
         AND revoked    = FALSE
         AND expires_at > NOW()
       LIMIT 1`,
      [token]
    );
    return rows[0] ?? null;
  }

  /**
   * Revoke (soft-delete) a single token by its string value.
   * Used by /api/logout to invalidate only the current session.
   * @param {string} token
   * @returns {Promise<boolean>} - true if a row was actually updated
   */
  static async revokeByToken(token) {
    const { rowCount } = await db.query(
      `UPDATE refresh_tokens
       SET revoked = TRUE
       WHERE token = $1 AND revoked = FALSE`,
      [token]
    );
    return rowCount > 0;
  }

  /**
   * Revoke ALL active refresh tokens for a user (force logout everywhere).
   * Useful for password-change / account-compromise flows.
   * @param {string} userId
   * @returns {Promise<number>} - number of tokens revoked
   */
  static async revokeAllForUser(userId) {
    const { rowCount } = await db.query(
      `UPDATE refresh_tokens
       SET revoked = TRUE
       WHERE user_id = $1 AND revoked = FALSE`,
      [userId]
    );
    return rowCount;
  }

  /**
   * Hard-delete expired/revoked tokens older than `days` days.
   * Call this from a scheduled job to keep the table lean.
   * @param {number} days
   */
  static async purgeOld(days = 30) {
    const { rowCount } = await db.query(
      `DELETE FROM refresh_tokens
       WHERE (revoked = TRUE OR expires_at < NOW())
         AND created_at < NOW() - INTERVAL '${parseInt(days)} days'`
    );
    return rowCount;
  }
}

module.exports = RefreshTokenModel;
