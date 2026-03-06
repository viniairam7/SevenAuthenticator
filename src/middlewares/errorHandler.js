'use strict';

const { AuthError } = require('../services/AuthService');

function errorHandler(err, req, res, next) {
  if (err instanceof AuthError) {
    return res.status(err.statusCode).json({
      success: false,
      error: err.message,
    });
  }

  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({
      success: false,
      error: 'Malformed JSON body.',
    });
  }

  if (err.code === '23505') {
    return res.status(409).json({
      success: false,
      error: 'A record with that value already exists.',
    });
  }

  console.error('[errorHandler]', err);
  return res.status(500).json({
    success: false,
    error: 'An unexpected error occurred. Please try again later.',
  });
}

module.exports = { errorHandler };