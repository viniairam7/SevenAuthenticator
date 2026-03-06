// src/routes/authRoutes.js
// ─────────────────────────────────────────────────────────────────────────────
// SevenAuthenticator — Route definitions
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

const { Router } = require('express');
const AuthController  = require('../controllers/AuthController');
const { requireAuth } = require('../middlewares/authMiddleware');

const router = Router();

// ── Public routes ─────────────────────────────────────────────────────────────

// 1. Register a new account
router.post('/register', AuthController.register);

// 2. Login → receive access + refresh tokens
router.post('/login', AuthController.login);

// 3. Exchange a valid refresh token for a new access token
router.post('/refresh', AuthController.refresh);

// 4. Logout → revoke current refresh token
router.post('/logout', AuthController.logout);

// ── Protected routes ──────────────────────────────────────────────────────────
// requireAuth validates the JWT access token before the handler runs.
// No auth library — the middleware is hand-written in authMiddleware.js.

// 4. Get current user profile
router.get('/me', requireAuth, AuthController.me);

module.exports = router;
