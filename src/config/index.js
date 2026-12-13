'use strict';
require('dotenv').config();
const crypto = require('crypto');

const env = process.env;
const isProd = env.NODE_ENV === 'production';

/**
 * TLS settings for the database connection. The server certificate is always verified.
 * Providers with their own CA (e.g. Aiven) need it via DB_SSL_CA (PEM text, "\n" allowed)
 * or DB_SSL_CA_FILE (path relative to the project root); otherwise system CAs are used.
 */
function readDbCa() {
  const fs = require('fs');
  const path = require('path');
  let ca = env.DB_SSL_CA ? env.DB_SSL_CA.replace(/\\n/g, '\n') : null;
  if (!ca && env.DB_SSL_CA_FILE) {
    const file = [path.resolve(__dirname, '../..', env.DB_SSL_CA_FILE), path.resolve(process.cwd(), env.DB_SSL_CA_FILE)]
      .find((f) => fs.existsSync(f));
    if (file) ca = fs.readFileSync(file, 'utf8');
    else console.warn(`[config] DB_SSL_CA_FILE ${env.DB_SSL_CA_FILE} not found - using system CAs.`);
  }
  return { minVersion: 'TLSv1.2', rejectUnauthorized: true, ...(ca ? { ca } : {}) };
}

function int(name, def) {
  const raw = env[name];
  if (raw === undefined || raw === '') return def;
  if (!/^\d+$/.test(String(raw))) throw new Error(`Invalid ${name}: expected a positive integer.`);
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`Invalid ${name}: expected a non-negative integer.`);
  return n;
}

function bounded(name, def, min, max) {
  const value = int(name, def);
  if (value < min || value > max) throw new Error(`Invalid ${name}: must be between ${min} and ${max}.`);
  return value;
}

let sessionSecret = env.SESSION_SECRET;
const isPlaceholder = (value) => /change[-_ ]?me|change[-_ ]?this|dev[-_ ]?only|replace[-_ ]?me|your[-_ ]/i.test(String(value || ''));
if (!sessionSecret || sessionSecret.length < 64 || isPlaceholder(sessionSecret)) {
  if (isProd) {
    console.error('FATAL: SESSION_SECRET must be a unique random value of at least 64 characters in production.');
    process.exit(1);
  }
  sessionSecret = crypto.randomBytes(48).toString('hex');
  console.warn('[config] SESSION_SECRET missing/weak - using a random one (sessions reset on restart).');
}

// 32-byte key for AES-256-GCM encryption of TOTP secrets.
// Derived from ENCRYPTION_KEY (or the session secret) so the raw value never needs a fixed format.
const encryptionSecret = env.ENCRYPTION_KEY || sessionSecret;
const encryptionKey = crypto
  .createHash('sha256')
  .update(encryptionSecret)
  .digest();

const appUrl = (env.APP_URL || `http://localhost:${int('PORT', 3000)}`).replace(/\/+$/, '');
const trustProxy = int('TRUST_PROXY', 0);
const cookieSecure = env.COOKIE_SECURE === 'true';
const bcryptRounds = Math.max(12, Math.min(15, int('BCRYPT_ROUNDS', 12)));
const adminEmail = String(env.ADMIN_EMAIL || '').trim().toLowerCase();

// Fail closed in production: never start a public deployment with known demo secrets,
// HTTP reset links, non-Secure cookies, or no working email channel for mandatory 2FA.
if (isProd) {
  const problems = [];
  if (!env.ENCRYPTION_KEY || env.ENCRYPTION_KEY.length < 32 || isPlaceholder(env.ENCRYPTION_KEY)) problems.push('ENCRYPTION_KEY must be a unique random value of at least 32 characters.');
  if (env.ENCRYPTION_KEY === sessionSecret) problems.push('ENCRYPTION_KEY must be different from SESSION_SECRET.');
  if (!cookieSecure) problems.push('COOKIE_SECURE=true is required in production.');
  let validHttpsAppUrl = false;
  try {
    const parsedAppUrl = new URL(appUrl);
    validHttpsAppUrl = parsedAppUrl.protocol === 'https:' && !!parsedAppUrl.hostname && !parsedAppUrl.username && !parsedAppUrl.password && !parsedAppUrl.search && !parsedAppUrl.hash && parsedAppUrl.pathname === '/';
  } catch {}
  if (!validHttpsAppUrl) problems.push('APP_URL must be a valid HTTPS origin in production.');
  if (!env.NETLIFY && trustProxy < 1) problems.push('Set TRUST_PROXY=1 (or the trusted proxy hop count) behind your HTTPS reverse proxy.');
  if (!env.SMTP_HOST) problems.push('SMTP_HOST is required because sign-in verification codes are sent by email.');
  if (env.SMTP_HOST && env.SMTP_SECURE !== 'true' && int('SMTP_PORT', 587) !== 465 && env.SMTP_REQUIRE_TLS !== 'true') problems.push('SMTP_REQUIRE_TLS=true is required for STARTTLS on non-implicit-TLS SMTP connections.');
  if (!env.DB_PASSWORD || env.DB_PASSWORD.length < 16 || isPlaceholder(env.DB_PASSWORD)) problems.push('DB_PASSWORD must be a unique non-placeholder value of at least 16 characters.');
  if (!env.ADMIN_USERNAME || !/^[A-Za-z0-9_]{3,30}$/.test(env.ADMIN_USERNAME) || !/^[^\s@<>\"']{1,64}@[A-Za-z0-9.-]{1,185}\.[A-Za-z]{2,}$/.test(adminEmail) || adminEmail.length > 254 || !env.ADMIN_PASSWORD || isPlaceholder(env.ADMIN_PASSWORD)) problems.push('Set a valid ADMIN_USERNAME, ADMIN_EMAIL and unique ADMIN_PASSWORD.');
  if (env.ADMIN_PASSWORD && (Array.from(env.ADMIN_PASSWORD).length < 12 || Buffer.byteLength(env.ADMIN_PASSWORD, 'utf8') > 72 || !/[a-z]/.test(env.ADMIN_PASSWORD) || !/[A-Z]/.test(env.ADMIN_PASSWORD) || !/[0-9]/.test(env.ADMIN_PASSWORD) || !/[^A-Za-z0-9]/.test(env.ADMIN_PASSWORD) || env.ADMIN_PASSWORD.toLowerCase().includes(String(env.ADMIN_USERNAME || '').toLowerCase()))) problems.push('ADMIN_PASSWORD must meet the 12-character, mixed-character and 72-byte password policy.');
  if (problems.length) {
    console.error('FATAL: unsafe production configuration:\n- ' + problems.join('\n- '));
    process.exit(1);
  }
}

module.exports = {
  isProd,
  port: int('PORT', 3000),
  appUrl,
  appName: 'ShostaBazar',
  trustProxy,
  cookieSecure,
  sessionSecret,
  encryptionKey,

  db: {
    host: env.DB_HOST || 'localhost',
    port: int('DB_PORT', 3306),
    user: env.DB_USER || 'shostabazar',
    password: env.DB_PASSWORD || '',
    database: env.DB_NAME || 'shostabazar',
    poolSize: int('DB_POOL_SIZE', 10),
    connectRetries: int('DB_CONNECT_RETRIES', 30),
    // TLS to a cloud MySQL (Aiven, TiDB Cloud, PlanetScale-compatible...).
    ssl: env.DB_SSL === 'true' ? readDbCa() : null,
  },

  security: {
    maxFailedAttempts: bounded('MAX_FAILED_ATTEMPTS', 3, 3, 10),
    lockMinutes: bounded('LOCK_MINUTES', 15, 1, 1440),
    idleTimeoutMinutes: bounded('SESSION_IDLE_MINUTES', 15, 5, 120),
    absoluteTimeoutHours: bounded('SESSION_ABSOLUTE_HOURS', 8, 1, 24),
    otpTtlMinutes: bounded('OTP_TTL_MINUTES', 5, 1, 10),
    otpMaxAttempts: 5,
    resetTtlMinutes: bounded('RESET_TTL_MINUTES', 15, 5, 60),
    bcryptRounds,
    // bcrypt processes at most 72 UTF-8 bytes; validation enforces this ceiling.
    passwordMinLength: Math.max(12, int('PASSWORD_MIN_LENGTH', 12)),
    passwordMaxBytes: 72,
  },

  mail: {
    host: env.SMTP_HOST || '',
    port: int('SMTP_PORT', 587),
    secure: env.SMTP_SECURE === 'true',
    user: env.SMTP_USER || '',
    pass: env.SMTP_PASS || '',
    from: env.MAIL_FROM || 'ShostaBazar Security <no-reply@shostabazar.local>',
  },

  sms: {
    twilioSid: env.TWILIO_ACCOUNT_SID || '',
    twilioToken: env.TWILIO_AUTH_TOKEN || '',
    twilioFrom: env.TWILIO_FROM || '',
  },

  // Development mailbox is never enabled in production, even if DEV_MAILBOX=true.
  // In development it is opt-in via DEV_MAILBOX=true; it does not affect SMTP/Twilio delivery.
  devMailbox: !isProd && env.DEV_MAILBOX === 'true',

  admin: {
    username: env.ADMIN_USERNAME || '',
    email: adminEmail,
    password: env.ADMIN_PASSWORD || '',
  },
  seedDemoData: env.SEED_DEMO_DATA !== 'false',
};
