'use strict';
const express = require('express');
const { query } = require('../config/db');

// Development-only "inbox" that shows the emails/SMS the app would send.
// Mounted only outside production when DEV_MAILBOX=true.
const router = express.Router();

router.get('/mailbox', async (req, res, next) => {
  // Keep the offline demo inbox on the machine running the app; never expose
  // OTPs or password-reset links to another device on a shared network.
  const remote = req.socket.remoteAddress || '';
  const loopback = remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1';
  const localHost = /^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(req.get('host') || '');
  if (!loopback || !localHost) return res.status(404).render('error', { title: 'Not found', status: 404, message: 'The page you are looking for does not exist.' });
  res.set('Cache-Control', 'no-store');
  res.set('Referrer-Policy', 'no-referrer');
  try {
    const messages = await query('SELECT * FROM dev_mailbox ORDER BY id DESC LIMIT 30');
    res.render('dev-mailbox', { title: 'Dev mailbox', messages });
  } catch (err) { next(err); }
});

module.exports = router;
