// src/services/TokenService.js
// ─────────────────────────────────────────────────────────────────────────────
// SevenAuthenticator — Token Service
//
// Responsibilities:
//   • Generate short-lived Access Tokens (JWT, 15 min)
//   • Generate opaque Refresh Tokens (UUID, 7 days)
//   • Verify / decode Access Tokens without any external auth middleware
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

require('dotenv').config();
const jwt  = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

// ─── Configuration ───────────────────────────────────────────────────────────

const ACCESS_SECRET  = process.env.JWT_ACCESS_SECRET;
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET; // kept for future signed-refresh variant
const ACCESS_EXPIRES = process.env.ACCESS_TOKEN_EXPIRES_IN || '15m';
const REFRESH_DAYS   = parseInt(process.env.REFRESH_TOKEN_EXPIRES_DAYS || '7');

if (!ACCESS_SECRET || !REFRESH_SECRET) {
  throw new Error(
    '[TokenService] JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must be set in .env'
  );
}

// ─── Service ─────────────────────────────────────────────────────────────────

class TokenService {
  // ── Access Token ────────────────────────────────────────────────────────────

  /**
   * Generate a signed JWT Access Token.
   *
   * Payload embeds only non-sensitive, stable user data:
   *   sub   — user UUID (standard "subject" claim)
   *   email — for convenience in client-side display
   *   iat   — issued-at  (added automatically by jsonwebtoken)
   *   exp   — expiry     (added automatically via `expiresIn`)
   *
   * ⚠️  Never include the password hash or secrets in the payload.
   *
   * @param {{ id: string, email: string }} user
   * @returns {string} Signed JWT string
   */
  static generateAccessToken(user) {
    const payload = {
      sub:   user.id,
      email: user.email,
    };

    return jwt.sign(payload, ACCESS_SECRET, {
      expiresIn: ACCESS_EXPIRES,
      algorithm: 'HS256',
    });
  }

  /**
   * Verify and decode an Access Token.
   *
   * @param {string} token  - Raw JWT string (without "Bearer " prefix)
   * @returns {{ sub: string, email: string, iat: number, exp: number }}
   * @throws {jwt.JsonWebTokenError | jwt.TokenExpiredError}
   */
  static verifyAccessToken(token) {
    // jwt.verify throws on tampered / expired tokens — callers must catch
    return jwt.verify(token, ACCESS_SECRET, { algorithms: ['HS256'] });
  }

  // ── Refresh Token ───────────────────────────────────────────────────────────

  /**
   * Generate an opaque Refresh Token (UUID v4).
   *
   * Using a random UUID keeps the token simple and forces server-side
   * validation (the DB is the single source of truth for validity).
   *
   * @returns {{ token: string, expiresAt: Date }}
   */
  static generateRefreshToken() {
    const token     = uuidv4();
    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + REFRESH_DAYS);

    return { token, expiresAt };
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────

  /**
   * Extract the raw token string from an Authorization header value.
   * Handles both  "Bearer <token>"  and bare  "<token>"  formats.
   *
   * @param {string|undefined} authHeader
   * @returns {string|null}
   */
  static extractBearerToken(authHeader) {
    if (!authHeader) return null;
    if (authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
    return authHeader.trim() || null;
  }
}

module.exports = TokenService;
