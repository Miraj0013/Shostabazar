# ShostaBazar focused security fixes

This release fixes weaknesses in existing assignment features; it does not add CAPTCHA, passkeys, biometric authentication, or new security infrastructure.

## Changes

1. **Developer mailbox exposure:** `/dev/mailbox` remains a local-development aid only. It is mounted only outside production when explicitly enabled, and the route rejects non-loopback connections and non-local Host headers. Responses are not cached and suppress referrers.
2. **SMTP transport:** Nodemailer now requires STARTTLS for non-implicit-TLS SMTP connections. Production configuration requires an explicit TLS policy for ordinary SMTP ports.
3. **Security configuration:** Failed-attempt, lockout, session, OTP, and reset time values are validated against bounded ranges at startup. Zero, negative, malformed, and extreme values are rejected.
4. **Sensitive account actions:** Current password is required before changing the phone number, enabling/disabling authenticator 2FA, or deleting a remembered device.
5. **Password reset token privacy:** Reset GET/POST responses set `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
6. **Runtime:** Docker uses Node.js 24; the package minimum is Node.js 22.16 or later.
7. **Safe integration tests:** The destructive E2E suite requires explicit opt-in and a database name ending in `_test`.

## Verification performed

- All JavaScript files passed `node --check` after edits.
- `package.json` and `package-lock.json` parse as valid JSON.
- Configuration defaults load with a stubbed dotenv module.
- Invalid `MAX_FAILED_ATTEMPTS=0` is rejected.
- Out-of-range `SESSION_IDLE_MINUTES=9999` is rejected.

## Verification not completed

The full HTTP integration suite was not run. Dependency installation (`npm ci`) timed out in this environment, the available Node runtime is v22.16.0, and no MySQL test service is available. Run the guarded suite against a disposable `*_test` database before treating the application as fully verified.

## Remaining operational considerations

- Use HTTPS and `COOKIE_SECURE=true` in production.
- Configure real SMTP credentials and verify delivery. SMS alerts require Twilio credentials and verified phone numbers.
- The built-in rate limiter is process-local; this is adequate for a single-instance course deployment but not a shared multi-instance deployment.
- Three-attempt account lockout can be abused to temporarily lock a targeted account; the existing per-IP login limiter reduces, but does not eliminate, this inherent trade-off in the assignment's lockout requirement.
