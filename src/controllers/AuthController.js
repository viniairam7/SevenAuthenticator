// src/controllers/AuthController.js
// ─────────────────────────────────────────────────────────────────────────────
// SevenAuthenticator — Auth Controller
//
// Thin HTTP layer: parse request → call AuthService → format response.
// No business logic lives here.
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

const { AuthService } = require('../services/AuthService');

// ─── Cookie config ───────────────────────────────────────────────────────────

const REFRESH_COOKIE_OPTIONS = {
  httpOnly: true,           // Not accessible via document.cookie (XSS protection)
  secure:   process.env.NODE_ENV === 'production', // HTTPS only in prod
  sameSite: 'Strict',       // CSRF mitigation
  maxAge:   7 * 24 * 60 * 60 * 1000, // 7 days in ms
  path:     '/api',         // Cookie sent only to /api/* routes
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

/**
 * Resolve the refresh token from: body → HttpOnly cookie
 * (supports both API clients and browsers)
 */
function extractRefreshToken(req) {
  return req.body?.refreshToken || req.cookies?.refreshToken || null;
}

/**
 * Wrap async route handlers so errors propagate to the global error handler.
 */
function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

// ─── Controller ──────────────────────────────────────────────────────────────

class AuthController {
  /**
   * POST /api/register
   * Body: { email, password }
   */
  static register = asyncHandler(async (req, res) => {
    const { email, password } = req.body;

    const user = await AuthService.register(email, password);

    return res.status(201).json({
      success: true,
      message: 'Account created successfully.',
      data: {
        user: {
          id:         user.id,
          email:      user.email,
          created_at: user.created_at,
        },
      },
    });
  });

  /**
   * POST /api/login
   * Body: { email, password }
   */
  static login = asyncHandler(async (req, res) => {
    const { email, password } = req.body;

    const { accessToken, refreshToken, expiresAt, user } =
      await AuthService.login(email, password);

    // Set refresh token as HttpOnly cookie (browsers)
    res.cookie('refreshToken', refreshToken, REFRESH_COOKIE_OPTIONS);

    return res.status(200).json({
      success: true,
      message: 'Login successful.',
      data: {
        accessToken,
        // Also return refresh token in body for non-browser API clients
        refreshToken,
        expiresAt,
        user,
      },
    });
  });

  /**
   * POST /api/refresh
   * Body (optional): { refreshToken }
   * Cookie (optional): refreshToken (HttpOnly)
   */
  static refresh = asyncHandler(async (req, res) => {
    const refreshToken = extractRefreshToken(req);

    const { accessToken } = await AuthService.refresh(refreshToken);

    return res.status(200).json({
      success: true,
      message: 'Access token refreshed.',
      data: { accessToken },
    });
  });

  /**
   * GET /api/me
   * Header: Authorization: Bearer <accessToken>
   * (protected by requireAuth middleware — req.user is already decoded)
   */
  static me = asyncHandler(async (req, res) => {
    // req.user.sub is the userId extracted from the JWT by the middleware
    const user = await AuthService.getMe(req.user.sub);

    return res.status(200).json({
      success: true,
      data: {
        user: {
          id:         user.id,
          email:      user.email,
          created_at: user.created_at,
          updated_at: user.updated_at,
        },
      },
    });
  });

  /**
   * POST /api/logout
   * Body (optional): { refreshToken }
   * Cookie (optional): refreshToken (HttpOnly)
   */
  static logout = asyncHandler(async (req, res) => {
    const refreshToken = extractRefreshToken(req);

    await AuthService.logout(refreshToken);

    // Clear the HttpOnly cookie on the client
    res.clearCookie('refreshToken', { path: '/api' });

    return res.status(200).json({
      success: true,
      message: 'Logged out successfully.',
    });
  });
}

module.exports = AuthController;
