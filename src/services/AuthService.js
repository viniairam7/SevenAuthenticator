// src/services/AuthService.js
// ─────────────────────────────────────────────────────────────────────────────
// SevenAuthenticator — Auth Service  (core business logic)
//
// Orchestrates UserModel, RefreshTokenModel, TokenService, and PasswordService.
// Controllers call only this service — no SQL or crypto leaks upward.
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

const UserModel         = require('../models/UserModel');
const RefreshTokenModel = require('../models/RefreshTokenModel');
const TokenService      = require('./TokenService');
const PasswordService   = require('./PasswordService');

// ─── Custom error class ───────────────────────────────────────────────────────

class AuthError extends Error {
  constructor(message, statusCode = 400) {
    super(message);
    this.name       = 'AuthError';
    this.statusCode = statusCode;
  }
}

// ─── Service ─────────────────────────────────────────────────────────────────

class AuthService {
  // ── 1. Register ─────────────────────────────────────────────────────────────

  /**
   * Create a new user account.
   *
   * Steps:
   *   1. Validate email format
   *   2. Validate password strength
   *   3. Check for duplicate email
   *   4. Hash password with bcrypt
   *   5. Persist user
   *
   * @param {string} email
   * @param {string} password  - Plaintext (hashed before storage)
   * @returns {Promise<{ id, email, created_at }>}
   * @throws {AuthError}
   */
  static async register(email, password) {
    // — Validate inputs —
    const emailCheck = PasswordService.validateEmail(email);
    if (!emailCheck.valid) throw new AuthError(emailCheck.message, 400);

    const passCheck = PasswordService.validatePassword(password);
    if (!passCheck.valid) throw new AuthError(passCheck.message, 400);

    // — Check for existing account —
    const existing = await UserModel.findByEmail(email);
    if (existing) {
      throw new AuthError('An account with this email already exists.', 409);
    }

    // — Hash & store —
    const hashedPassword = await PasswordService.hash(password);
    const user = await UserModel.create(email, hashedPassword);

    return user; // { id, email, created_at }
  }

  // ── 2. Login ─────────────────────────────────────────────────────────────────

  /**
   * Authenticate a user and open a new session.
   *
   * Steps:
   *   1. Look up user by email
   *   2. Verify password against stored bcrypt hash
   *   3. Generate JWT access token (15 min)
   *   4. Generate opaque refresh token (7 days)
   *   5. Persist refresh token in DB
   *
   * ⚠️  Both "user not found" and "wrong password" return the same generic
   *     error message to prevent user-enumeration attacks.
   *
   * @param {string} email
   * @param {string} password
   * @returns {Promise<{ accessToken, refreshToken, expiresAt, user }>}
   * @throws {AuthError}
   */
  static async login(email, password) {
    if (!email || !password) {
      throw new AuthError('Email and password are required.', 400);
    }

    // — Fetch user (including the hashed password column) —
    const user = await UserModel.findByEmail(email);

    // — Constant-time comparison even when user doesn't exist (dummy hash) —
    const dummyHash = '$2b$12$invalidhashusedtopreventinenumerationXXXXXXXXXXXXXXXXXX';
    const hashToCompare = user ? user.password : dummyHash;
    const passwordMatch = await PasswordService.compare(password, hashToCompare);

    if (!user || !passwordMatch) {
      throw new AuthError('Invalid email or password.', 401);
    }

    // — Issue tokens —
    const accessToken = TokenService.generateAccessToken({
      id:    user.id,
      email: user.email,
    });

    const { token: refreshToken, expiresAt } = TokenService.generateRefreshToken();

    // — Persist refresh token —
    await RefreshTokenModel.create(user.id, refreshToken, expiresAt);

    return {
      accessToken,
      refreshToken,
      expiresAt,
      user: {
        id:    user.id,
        email: user.email,
      },
    };
  }

  // ── 3. Refresh ───────────────────────────────────────────────────────────────

  /**
   * Exchange a valid refresh token for a new access token.
   *
   * Steps:
   *   1. Look up the token in the DB (must exist, not revoked, not expired)
   *   2. Fetch the associated user
   *   3. Issue a fresh access token
   *
   * @param {string} refreshToken
   * @returns {Promise<{ accessToken }>}
   * @throws {AuthError}
   */
  static async refresh(refreshToken) {
    if (!refreshToken) {
      throw new AuthError('Refresh token is required.', 400);
    }

    // — Validate against DB (single source of truth) —
    const tokenRecord = await RefreshTokenModel.findValid(refreshToken);
    if (!tokenRecord) {
      throw new AuthError('Invalid or expired refresh token.', 401);
    }

    // — Fetch the owner —
    const user = await UserModel.findById(tokenRecord.user_id);
    if (!user) {
      // Orphaned token — clean up and reject
      await RefreshTokenModel.revokeByToken(refreshToken);
      throw new AuthError('User not found.', 401);
    }

    // — Issue a new access token —
    const accessToken = TokenService.generateAccessToken({
      id:    user.id,
      email: user.email,
    });

    return { accessToken };
  }

  // ── 4. Get current user ──────────────────────────────────────────────────────

  /**
   * Return safe profile information for the authenticated user.
   * The user ID is taken from the already-validated JWT payload
   * (decoded upstream by the auth middleware).
   *
   * @param {string} userId  - UUID from JWT `sub` claim
   * @returns {Promise<{ id, email, created_at, updated_at }>}
   * @throws {AuthError}
   */
  static async getMe(userId) {
    const user = await UserModel.findById(userId);
    if (!user) throw new AuthError('User not found.', 404);
    return user;
  }

  // ── 5. Logout ────────────────────────────────────────────────────────────────

  /**
   * Invalidate the current refresh token, ending this session only.
   *
   * @param {string} refreshToken
   * @returns {Promise<void>}
   * @throws {AuthError}
   */
  static async logout(refreshToken) {
    if (!refreshToken) {
      throw new AuthError('Refresh token is required.', 400);
    }

    const revoked = await RefreshTokenModel.revokeByToken(refreshToken);

    // If the token wasn't found / already revoked, treat as success
    // (idempotent logout prevents information leakage)
    if (!revoked) {
      console.warn('[AuthService] logout called with unknown/already-revoked token');
    }
  }
}

module.exports = { AuthService, AuthError };
