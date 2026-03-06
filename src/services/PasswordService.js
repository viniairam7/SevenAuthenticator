// src/services/PasswordService.js
// ─────────────────────────────────────────────────────────────────────────────
// SevenAuthenticator — Password Service
//
// Wraps bcrypt so the rest of the codebase never imports it directly.
// Cost factor is read from .env (default 12 — a good balance between
// security and latency on commodity hardware).
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

require('dotenv').config();
const bcrypt = require('bcrypt');

const SALT_ROUNDS = parseInt(process.env.BCRYPT_SALT_ROUNDS || '12');

// ─── Validation constants ─────────────────────────────────────────────────────

const PASSWORD_MIN_LENGTH = 8;

// RFC 5322-compliant email regex (practical subset)
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// ─── Service ─────────────────────────────────────────────────────────────────

class PasswordService {
  /**
   * Validate password strength rules.
   * @param {string} password
   * @returns {{ valid: boolean, message?: string }}
   */
  static validatePassword(password) {
    if (!password || typeof password !== 'string') {
      return { valid: false, message: 'Password is required.' };
    }
    if (password.length < PASSWORD_MIN_LENGTH) {
      return {
        valid: false,
        message: `Password must be at least ${PASSWORD_MIN_LENGTH} characters long.`,
      };
    }
    return { valid: true };
  }

  /**
   * Validate email format.
   * @param {string} email
   * @returns {{ valid: boolean, message?: string }}
   */
  static validateEmail(email) {
    if (!email || typeof email !== 'string') {
      return { valid: false, message: 'Email is required.' };
    }
    if (!EMAIL_REGEX.test(email.trim())) {
      return { valid: false, message: 'Invalid email format.' };
    }
    return { valid: true };
  }

  /**
   * Hash a plaintext password using bcrypt.
   * bcrypt automatically handles salting — never pre-salt manually.
   *
   * @param {string} plaintext
   * @returns {Promise<string>} bcrypt hash
   */
  static async hash(plaintext) {
    return bcrypt.hash(plaintext, SALT_ROUNDS);
  }

  /**
   * Safely compare a plaintext password against a stored bcrypt hash.
   * Uses bcrypt's constant-time compare to prevent timing attacks.
   *
   * @param {string} plaintext
   * @param {string} hash
   * @returns {Promise<boolean>}
   */
  static async compare(plaintext, hash) {
    return bcrypt.compare(plaintext, hash);
  }
}

module.exports = PasswordService;
