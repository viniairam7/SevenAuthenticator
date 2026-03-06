// src/middlewares/authMiddleware.js
// ─────────────────────────────────────────────────────────────────────────────
// SevenAuthenticator — Auth Middleware
//
// Manually intercepts requests, validates the JWT access token and attaches
// the decoded user payload to req.user.
//
// NO external auth framework is used — every check is done by hand.
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

const jwt          = require('jsonwebtoken');
const TokenService = require('../services/TokenService');

/**
 * Protect a route by requiring a valid JWT Access Token.
 *
 * Token lookup order:
 *   1. Authorization: Bearer <token>   (standard API usage)
 *   2. Cookie: accessToken             (browser / HttpOnly cookie fallback)
 *
 * On success  → calls next() with req.user = { sub, email, iat, exp }
 * On failure  → responds 401 immediately (never calls next)
 */
function requireAuth(req, res, next) {
  let rawToken = null;

  // ── 1. Try Authorization header ──────────────────────────────────────────
  const authHeader = req.headers['authorization'];
  rawToken = TokenService.extractBearerToken(authHeader);

  // ── 2. Fall back to cookie ───────────────────────────────────────────────
  if (!rawToken && req.cookies?.accessToken) {
    rawToken = req.cookies.accessToken;
  }

  if (!rawToken) {
    return res.status(401).json({
      success: false,
      error: 'Access token is missing. Please log in.',
    });
  }

  // ── 3. Verify signature + expiry (handled by jsonwebtoken) ───────────────
  try {
    const decoded = TokenService.verifyAccessToken(rawToken);

    // Attach the decoded payload so downstream handlers can read it
    req.user = decoded; // { sub: userId, email, iat, exp }
    return next();

  } catch (err) {
    // jsonwebtoken throws named error types — surface them clearly
    if (err instanceof jwt.TokenExpiredError) {
      return res.status(401).json({
        success: false,
        error: 'Access token has expired. Please refresh your session.',
        code:  'TOKEN_EXPIRED',
      });
    }

    if (err instanceof jwt.JsonWebTokenError) {
      return res.status(401).json({
        success: false,
        error: 'Invalid access token.',
        code:  'TOKEN_INVALID',
      });
    }

    // Unexpected error — log and return generic 500
    console.error('[authMiddleware] Unexpected error during token verification:', err);
    return res.status(500).json({
      success: false,
      error: 'Internal server error during authentication.',
    });
  }
}

module.exports = { requireAuth };
