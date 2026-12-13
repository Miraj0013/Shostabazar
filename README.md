# ShostaBazar

A secure, server-rendered online marketplace course project built with Express 5,
EJS, MySQL-compatible SQL, and vanilla JavaScript.

## Included features

- User registration, login and email one-time-code verification (2FA).
- Password hashing, password policy, failed-login lockout and password recovery.
- Optional authenticator-app TOTP, trusted-device tracking and security alerts.
- Product listing, search, product details, purchasing and order history.
- Admin dashboard, user/product management and security audit logs.
- SQL injection, XSS, CSRF, session, authorization and rate-limit protections.

## Free deployment

The repository is prepared for Netlify Functions plus TiDB Cloud Starter. Follow
[`DEPLOY_FREE.md`](DEPLOY_FREE.md) for the complete setup, environment variables,
Gmail SMTP configuration and first-deploy checklist.

## Local development

Requires Node.js 22.16 or newer and a reachable MySQL-compatible database.

1. Install dependencies: `npm ci`
2. Configure local variables using `.env` (see `netlify.env.example` as a reference).
3. Set `NODE_ENV=development`, `DEV_MAILBOX=true`, and a local database host.
4. Initialize tables: `npm run db:init`
5. Start: `npm start`

The local development mailbox is available at `/dev/mailbox` only when development
mode and `DEV_MAILBOX=true` are enabled. Never enable it in production.

## Tests

`npm test` runs the destructive HTTP end-to-end suite against a disposable database
whose name ends in `_test`. It requires `NODE_ENV=development`, `DEV_MAILBOX=true`,
and `TEST_ALLOW_DESTRUCTIVE=true`. Never point it at production data.

## Project structure

- `src/` — Express app, configuration, middleware, routes and services.
- `views/` — EJS templates.
- `public/` — CSS, JavaScript and static assets.
- `database/` — schema and initialization.
- `netlify/functions/` — serverless Express entry point.
- `tests/` — guarded HTTP security integration suite.
- `DEPLOY_FREE.md` — free deployment instructions.
