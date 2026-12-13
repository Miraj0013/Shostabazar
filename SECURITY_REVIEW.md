# ShostaBazar – Security Review and Acceptance Checklist

**Scope:** source review of the uploaded ShostaBazar project, focused on the requested login, registration, landing/dashboard, admin search and web-application security requirements. This is a code review, not a guarantee that a deployed system is invulnerable.

The project is a responsive, mobile-friendly web app. It is not a native iOS/Android application.

## 1. Requirement checklist

| Requested requirement | Implementation in this project | Status |
|---|---|---|
| Username and password | Registration with validated username, unique email and password; login accepts username or email | Implemented |
| Two-factor authentication | Password step followed by 6-digit email OTP; optional SMS delivery; optional RFC 6238 TOTP authenticator with QR setup | Implemented |
| Hashed passwords | bcrypt, per-password random salt, work factor 12; plaintext passwords are not stored | Implemented |
| Lock after 3 failed attempts | Account-wide failed-password and failed-2FA counter; 15-minute lockout and email alert; update serialized with a database row lock | Implemented |
| Password recovery | 256-bit random link, stored as SHA-256 hash, 15-minute expiry, one use; password change increments session version; reset consumption is transactional | Implemented |
| Password minimum/strength | At least 12 characters, lower/upper/digit/special, common-password and username/email checks; maximum 72 UTF-8 bytes for bcrypt compatibility | Implemented |
| New-device alerts | Signed HTTP-only device cookie; all unrecognised browsers, including the first, generate email and optional SMS alerts | Implemented |
| SQL injection protection | MySQL placeholders for values, `multipleStatements:false`, validated numeric IDs, fixed sort whitelist and escaped LIKE search patterns | Implemented |
| XSS protection | EJS escaped interpolation for untrusted output, external-only scripts/styles, restrictive CSP | Implemented |
| CSRF protection | Per-session synchronizer token checked on every state-changing request; constant-time comparison; `SameSite=Strict` session cookie | Implemented |
| Session timeout | MySQL-backed server sessions; 15-minute idle timeout and 8-hour absolute timeout; session ID regenerated during login | Implemented |
| Admin dashboard and search | Admin-only overview, user search/actions, security-log search/filter and product search/moderation | Implemented |
| Landing and marketplace search | Landing page, responsive marketplace dashboard with product search, categories, sorting and pagination | Implemented |

## 2. Security improvements made during this review

1. **bcrypt input boundary:** passwords are now limited to 72 UTF-8 bytes. This prevents bcrypt from silently ignoring trailing bytes. The policy is enforced server-side and reflected in the registration/change/reset UI.
2. **OTP storage:** six-digit OTPs are stored as keyed HMAC-SHA-256 values rather than plain SHA-256 hashes. The OTP HMAC key is domain-separated from the AES-GCM key. A database-only disclosure is therefore insufficient to test all one million possible OTPs without the server key.
3. **Replay/race resistance:** TOTP steps and email OTP rows are consumed through conditional database updates. A reset token is claimed and the password is changed in one transaction, so concurrent submissions cannot both succeed.
4. **Lockout race resistance:** failed-attempt updates now lock the user row inside a transaction. Concurrent bad requests cannot simply overwrite the attempt counter.
5. **First-device notification:** the first browser is treated as an unrecognised device and produces an alert, not just later devices.
6. **Sensitive route throttling:** password changes, phone updates, authenticator setup/disable and device removal use an additional rate limit.
7. **Production configuration:** startup fails closed when production lacks separate strong session/encryption secrets, HTTPS/Secure-cookie settings, trusted proxy configuration (except the Netlify function), SMTP, database credentials or administrator credentials. Docker no longer ships with a known default administrator password or static application secrets.
8. **Password re-checks:** account password change and authenticator removal also enforce bcrypt’s 72-byte input boundary, rather than accepting a longer string that bcrypt may truncate.
9. **Request parsing:** the URL-encoded request parser is limited to 10 KB and 100 parameters.
10. **Email OTP delivery:** if the mandatory login email cannot be delivered (and no development mailbox copy is available), login verification fails closed rather than pretending an OTP was sent.

## 3. Important deployment instructions

- For local Docker development, copy `.env.example` to `.env`, set unique `MYSQL_ROOT_PASSWORD`, `DB_PASSWORD` and `ADMIN_PASSWORD`, and generate different random values for `SESSION_SECRET` and `ENCRYPTION_KEY`. Run `docker compose up --build` and use the local development mailbox for OTPs.
- For production, set `NODE_ENV=production`, `APP_URL` to an HTTPS origin, `COOKIE_SECURE=true`, `TRUST_PROXY` to the actual trusted proxy hop count, separate randomly generated secrets, strong unique database/admin credentials, and working SMTP settings. Keep `DEV_MAILBOX=false`.
- Put the app behind a correctly configured HTTPS reverse proxy. Do not expose the container's plain HTTP port directly to the public internet.
- Restrict database privileges to the application schema; use database TLS (`DB_SSL=true`) when the database connection crosses an untrusted network.
- Back up the database and the `ENCRYPTION_KEY` securely. Losing or rotating that key without a migration makes existing encrypted TOTP secrets unreadable.

## 4. Remaining limitations / residual risks

- Account lockout after three failures is a deliberate course requirement, but it can be abused to temporarily deny a victim access. Consider a recovery workflow, progressive throttling and/or risk-based challenges in a public deployment.
- Email OTP is weaker than a phishing-resistant factor. Prefer the authenticator-app TOTP option; a future WebAuthn/passkey implementation would be stronger. SMS is vulnerable to SIM-swap and telecom account attacks, so keep it supplemental.
- Phone numbers can currently be added without a separate ownership-verification step. Do not rely on SMS alerts as the sole notification channel.
- The IP rate limiter uses the default in-memory store. It resets on restart and is not shared across replicas. Use a shared Redis/database-backed store for horizontally scaled production.
- Password-reset responses have the same visible content for registered and unknown addresses, but synchronous SMTP delivery can still cause timing differences. A queued/asynchronous mail pipeline is preferable where strict timing-based account-enumeration resistance is required.
- There are no authenticator backup codes, CAPTCHA, breached-password corpus checks or phishing-resistant passkeys. Registration duplicate-account responses can reveal whether a username/email is already registered. There is also no shopping cart or online payment integration.
- Audit logging is best-effort: audit write errors are reported to server logs, but a database outage can prevent an audit event from being persisted.
- Email/SMS delivery depends on the configured provider and network; delivery to an inbox/phone is not guaranteed by the application.
- Dependency advisory scanning (`npm audit`) and full browser/DB integration tests were not completed in this editing environment. The attempted dependency installation timed out and no MySQL service was available. Run the documented test suite and `npm audit` in an environment with package-registry and MySQL access before public deployment.

## 5. Verification performed in this editing session

- `node --check` was run against every JavaScript source file after the changes; all passed syntax validation.
- The existing HTTP end-to-end suite was extended to check the 72-byte password boundary, keyed OTP hashing, concurrent reset-token use and first-device notification behavior. It contains 67 assertions/checks.
- The HTTP end-to-end suite was **not executed** here because dependencies could not be fully installed and a running MySQL database was not available. Do not interpret the static syntax check as a passing integration/security test.
