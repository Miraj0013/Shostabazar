# ShostaBazar — Secure Online Marketplace

**Cyber Security Course Project**  
*A web-based marketplace demonstrating secure authentication, marketplace workflows, and practical web application security controls.*

<p align="left">
  <strong>Live deployment:</strong>
  <a href="https://shostabazar.netlify.app/">https://shostabazar.netlify.app/</a>
  &nbsp; · &nbsp;
  <strong>Source repository:</strong>
  <a href="https://github.com/Miraj0013/Shostabazar">GitHub</a>
</p>

---

## 1. Project Overview

ShostaBazar is a server-rendered online marketplace developed as a Cyber Security course project. It provides a platform where registered users can browse products, publish their own listings, make purchases, and review their order history. An administrator can manage accounts and listings and review recorded security events.

Security is a central part of the project. The application combines password-based authentication with second-factor verification and applies controls intended to reduce common web application risks, including SQL injection, cross-site scripting (XSS), cross-site request forgery (CSRF), session abuse, brute-force login attempts, and unauthorised access.

The application is built with Node.js, Express, EJS, and a MySQL-compatible database. It can run locally or be deployed using Netlify Functions with a managed MySQL-compatible database such as TiDB Cloud.

## 2. Project Objectives

- Develop a functional marketplace with separate user and administrator capabilities.
- Implement secure registration, login, second-factor verification, and password recovery.
- Apply server-side input validation, secure session handling, access control, and database query protections.
- Record important security-related events for administrator review.
- Document the application structure and relational database design.

## 3. Main Features

### User and marketplace features

- Account registration and login using a username or email address.
- Email-based one-time verification codes during login.
- Optional authenticator-app verification using time-based one-time passwords (TOTP); SMS delivery can also be configured.
- Marketplace browsing with product search, category filtering, sorting, and pagination.
- Product listing creation and management by the listing owner.
- Product purchasing and personal order history.
- Account security settings, including password changes, authenticator setup, remembered-device management, and recent security activity.
- Password recovery through a time-limited, single-use reset link.

### Administrator features

- Administrative dashboard with marketplace and security-related information.
- User search and account management, including account status and role controls.
- Product search, moderation, and removal.
- Searchable security audit logs for events such as login failures, account lockouts, and access-control denials.

## 4. Security Design and Controls

The following controls are implemented in the application. They are intended to reduce risk; they should not be interpreted as a guarantee that the application is immune to attack.

| Security area | Implementation |
|---|---|
| Password storage | Passwords are stored as bcrypt hashes, not plaintext. The configured work factor is at least 12. |
| Password policy | Passwords require at least 12 characters, lowercase and uppercase letters, a number, and a special character. Common passwords and passwords containing the account username or email name are rejected. A 72-byte UTF-8 limit is enforced for bcrypt compatibility. |
| Two-factor authentication | Login uses a second verification step. Email OTP is supported, with optional authenticator-app TOTP and SMS delivery. |
| Failed-login protection | Repeated password or OTP failures trigger account lockout. The default policy locks an account after three failed attempts for 15 minutes. Rate limits provide an additional layer of protection. |
| Password recovery | Reset links use random, single-use tokens. Only token hashes are stored, and links expire after a limited period. |
| SQL injection prevention | Database operations use parameterised queries. User-controlled identifiers and sorting options are validated or restricted. |
| Cross-site scripting (XSS) | EJS escaped output and a restrictive Content Security Policy help prevent untrusted content from executing as script. |
| Cross-site request forgery (CSRF) | State-changing form submissions are protected by session-associated CSRF tokens. |
| Session security | Sessions are stored server-side in MySQL. Session identifiers are regenerated during authentication, and idle and absolute session timeouts are enforced. |
| Access control | Authenticated routes and administrator functions enforce role and ownership checks. |
| Audit logging | Security-sensitive events and administrator actions are recorded for review. |
| Sensitive data protection | OTP and password-reset tokens are stored as hashes; authenticator secrets are encrypted using AES-256-GCM. |
| Production configuration | Production startup validates critical secrets, HTTPS settings, database credentials, administrator credentials, and SMTP configuration. |

## 5. Application Architecture

ShostaBazar uses a server-rendered application structure:

1. The browser loads the user interface and static assets from the `public/` directory.
2. Application requests are handled by the Express 5 application.
3. EJS templates render pages on the server and return HTML to the browser.
4. The application reads and updates marketplace, account, session, and audit data in a MySQL-compatible database.
5. Nodemailer connects to an SMTP provider (configured for Gmail in the deployment guide) to deliver verification codes, password-reset messages, and security notifications. Twilio SMS is optional.

For the Netlify deployment, static assets are served by Netlify and application requests are forwarded to the serverless entry point in `netlify/functions/server.js`. The same Express application is used for local and serverless execution.

## 6. Database Design

The following entity-relationship diagram (ERD) presents the main database tables and their relationships. It is included from the project's `docs/` directory.

![ShostaBazar database entity-relationship diagram](docs/er-diagram.webp)

*Figure 1. ShostaBazar entity-relationship diagram.*

The database includes the following main entities:

| Table | Purpose |
|---|---|
| `users` | User identity, password hash, role, account status, and authentication settings. |
| `products` | Marketplace listings, seller ownership, price, stock, and listing status. |
| `orders` | Purchase records, including buyer, product, quantity, price snapshot, and order status. |
| `otp_codes` | Hashed one-time verification codes and their validity/usage state. |
| `password_resets` | Hashed password-reset tokens, expiry, and usage state. |
| `known_devices` | Remembered browser/device records used for new-device notifications. |
| `audit_logs` | Security and administrator activity records. |
| `dev_mailbox` | Development-only copies of outgoing email/SMS messages for local testing. This table is not a production email inbox. |

## 7. Technology Stack

| Component | Technology | Role in the project |
|---|---|---|
| Runtime | Node.js 22.16 or later | Server-side JavaScript runtime. |
| Web framework | Express 5 | Routing, middleware, and request handling. |
| Template engine | EJS | Server-side HTML rendering. |
| Front end | HTML, CSS, vanilla JavaScript | Browser interface and client-side interactions. |
| Database | MySQL-compatible SQL (including TiDB Cloud) | Persistent application data. |
| Database driver | `mysql2` | Database connections and parameterised queries. |
| Sessions | `express-session`, `express-mysql-session` | Server-side session management. |
| Password hashing | `bcryptjs` | Password hashing and verification. |
| Security middleware | `helmet`, `express-rate-limit` | Security headers and request throttling. |
| Email | `nodemailer` with SMTP | OTP, recovery, and security email delivery. |
| Authenticator setup | `qrcode` and TOTP utilities | QR generation and authenticator-app support. |
| Serverless adapter | `serverless-http` | Runs the Express application through a Netlify Function. |
| Hosting | Netlify | Static hosting and serverless application execution. |

## 8. Project Structure

```text
ShostaBazar/
├── database/
│   ├── init.js                 # Database schema setup and initial data
│   └── schema.sql              # Relational database schema
├── docs/
│   └── er-diagram.webp         # Database entity-relationship diagram
├── netlify/
│   └── functions/
│       └── server.js           # Netlify serverless entry point
├── public/
│   ├── css/                    # Stylesheets
│   ├── js/                     # Browser-side JavaScript
│   └── img/                    # Static image assets
├── src/
│   ├── config/                 # Application and database configuration
│   ├── middleware/             # Authentication and security middleware
│   ├── routes/                 # Authentication, marketplace, account, admin routes
│   ├── services/               # Authentication, notifications, audit logging
│   └── utils/                  # Validation, cryptography, and TOTP utilities
├── tests/
│   └── security-e2e.js         # Guarded HTTP security test suite
├── views/                      # EJS page templates
├── DEPLOY_FREE.md              # Netlify and TiDB deployment guide
├── SECURITY_FIXES.md           # Summary of focused security fixes
├── SECURITY_REVIEW.md          # Security review and known limitations
├── netlify.env.example         # Environment-variable reference for deployment
├── netlify.toml                # Netlify build, routing, and header configuration
├── package.json
└── server.js                   # Local application entry point
```

## 9. Local Setup

### Prerequisites

- Node.js **22.16.0 or later** and npm.
- MySQL 8 or another compatible MySQL database.
- A database and database user with permission to create and modify the application's tables.

### Installation

1. Clone the repository and enter the project directory:

   ```bash
   git clone https://github.com/Miraj0013/Shostabazar.git
   cd Shostabazar
   ```

2. Install the dependencies:

   ```bash
   npm ci
   ```

3. Create the application database in MySQL:

   ```sql
   CREATE DATABASE shostabazar
     CHARACTER SET utf8mb4
     COLLATE utf8mb4_unicode_ci;
   ```

4. Create a local `.env` file in the project root. Set development values for the database connection and administrator account. A basic local configuration can follow this pattern:

   ```dotenv
   NODE_ENV=development
   PORT=3000
   APP_URL=http://localhost:3000
   COOKIE_SECURE=false
   TRUST_PROXY=0
   DEV_MAILBOX=true

   SESSION_SECRET=replace_with_a_random_secret_of_at_least_64_characters
   ENCRYPTION_KEY=replace_with_a_different_random_secret

   DB_HOST=127.0.0.1
   DB_PORT=3306
   DB_USER=your_database_user
   DB_PASSWORD=your_database_password
   DB_NAME=shostabazar

   ADMIN_USERNAME=admin
   ADMIN_EMAIL=admin@example.com
   ADMIN_PASSWORD=choose_a_strong_local_password
   SEED_DEMO_DATA=true
   ```

   Generate separate random secrets for `SESSION_SECRET` and `ENCRYPTION_KEY` with:

   ```bash
   node -e "const c=require('crypto'); console.log('SESSION_SECRET='+c.randomBytes(48).toString('hex')); console.log('ENCRYPTION_KEY='+c.randomBytes(48).toString('hex'))"
   ```

   Replace the example values with your own credentials. Do not commit `.env` or share real passwords, SMTP credentials, or encryption/session secrets. For real email delivery during development, configure the SMTP variables shown in `netlify.env.example`. When `DEV_MAILBOX=true` is enabled in development, test messages can also be viewed at `/dev/mailbox`.

5. Initialise the database tables and initial administrator account:

   ```bash
   npm run db:init
   ```

6. Start the application:

   ```bash
   npm start
   ```

7. Open the application at [http://localhost:3000](http://localhost:3000).

> **Important:** The development mailbox is intended only for local development. The application disables it in production. Never deploy with `DEV_MAILBOX=true` as a substitute for configuring a real email provider.

## 10. Testing

The project includes a guarded HTTP end-to-end security test suite in `tests/security-e2e.js`. It contains checks for registration and password rules, two-factor authentication, account lockout, password recovery, SQL injection, XSS, CSRF, session handling, access control, marketplace behaviour, and security headers.

Run the suite with:

```bash
npm test
```

**Test safety requirements:** the suite performs database writes and is destructive to the database it uses. It must only be run against a disposable development database whose name ends in `_test`, with all required safeguards enabled:

- `NODE_ENV=development`
- `DEV_MAILBOX=true`
- `TEST_ALLOW_DESTRUCTIVE=true`
- `DB_NAME` set to a dedicated database name ending in `_test`

Never run the test suite against the live deployment or a database containing real user data. A successful syntax check or deployment does not, by itself, mean that the full integration suite has passed.

## 11. Deployment

The project includes deployment configuration for **Netlify Functions + TiDB Cloud Starter**. Gmail SMTP is used for email delivery in the documented setup.

- Read [`DEPLOY_FREE.md`](DEPLOY_FREE.md) for the complete deployment procedure and environment-variable checklist.
- Use [`netlify.env.example`](netlify.env.example) as a reference for the required variable names. It contains placeholders, not real credentials.
- Set production-only secrets and credentials in the hosting provider's environment-variable settings. Do not place them in source code or commit them to Git.
- Set `APP_URL` to the deployed HTTPS origin and keep `DEV_MAILBOX=false`.
- For Gmail, use a Google App Password with SMTP; do not use the account's normal Gmail password.

**Deployed application:** [https://shostabazar.netlify.app/](https://shostabazar.netlify.app/)

The deployment depends on the availability and correct configuration of Netlify, the database provider, and the configured email service. See the deployment guide for setup details and operational caveats.

## 12. Known Limitations and Future Improvements

- The application does not currently include an integrated shopping cart or online payment gateway; purchases use the implemented direct-purchase workflow.
- The built-in rate limiter uses process-local memory. It is not shared across multiple serverless instances and would need a shared store for horizontally scaled production use.
- SMS notifications require separate Twilio credentials and may involve provider charges. Email delivery depends on a correctly configured SMTP account.
- Email OTP is not phishing-resistant. Future work could include WebAuthn/passkeys, authenticator backup codes, and stronger account-recovery options.
- Additional improvements could include CAPTCHA or risk-based challenges, dependency/security scanning in CI, and broader browser-based integration testing.

## 13. Supporting Documentation

- [`DEPLOY_FREE.md`](DEPLOY_FREE.md) — deployment instructions for Netlify and TiDB Cloud.
- [`SECURITY_REVIEW.md`](SECURITY_REVIEW.md) — implementation review, security acceptance checklist, and residual risks.
- [`SECURITY_FIXES.md`](SECURITY_FIXES.md) — summary of focused security improvements and verification notes.
- [`docs/er-diagram.webp`](docs/er-diagram.webp) — database entity-relationship diagram.

---

**Project:** ShostaBazar  
**Category:** Cyber Security / Web Application Development  
**Deployment platform:** Netlify  
**Database platform:** MySQL-compatible database (TiDB Cloud in the documented deployment)
