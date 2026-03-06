// src/app.js
// ─────────────────────────────────────────────────────────────────────────────
// SevenAuthenticator — Express application factory
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

require('dotenv').config();
const express      = require('express');
const cookieParser = require('cookie-parser');
const authRoutes   = require('./routes/authRoutes');
const { errorHandler } = require('./middlewares/errorHandler');

const app = express();

// ─── Global middleware ────────────────────────────────────────────────────────

app.use(express.json());
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());

// ─── Security headers (manual — no Helmet dependency) ────────────────────────

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  next();
});

// ─── Health check ─────────────────────────────────────────────────────────────

app.get('/health', (_req, res) => {
  res.json({
    status:  'ok',
    service: 'SevenAuthenticator',
    time:    new Date().toISOString(),
  });
});

// ─── API routes ───────────────────────────────────────────────────────────────

app.use('/api', authRoutes);

// ─── 404 catch-all ───────────────────────────────────────────────────────────

app.use((_req, res) => {
  res.status(404).json({ success: false, error: 'Route not found.' });
});

// ─── Global error handler (must be last) ─────────────────────────────────────

app.use(errorHandler);

module.exports = app;
