# Deploy ShostaBazar for free (Netlify + TiDB Cloud Starter)

This edition is prepared for a small course/demo deployment. It uses the existing
Express application through a Netlify Function and a MySQL-compatible TiDB Cloud
Starter database. Both providers have free quotas/limits; this is not unlimited
hosting or a production SLA.

## 1. Create the database

1. Create a TiDB Cloud account at https://tidbcloud.com/.
2. Create a **Starter** instance and choose **MySQL Compatible**.
3. Keep the spending limit at **$0** to stay within the free quota.
4. Open the instance's **Connect** page and choose the Node.js / mysql2 connection
   method. Copy the host, port, username and password into a safe note.
5. In the SQL editor, create a database if one is not already provided:

   ```sql
   CREATE DATABASE IF NOT EXISTS shostabazar;
   ```

6. Set `DB_NAME=shostabazar`. TiDB Starter requires TLS; set `DB_SSL=true`.
   This project verifies the server certificate and uses the runtime's trusted
   certificate authorities. Do not set `DB_SSL_CA_FILE` for TiDB Starter.

## 2. Prepare GitHub

1. Create a new **private** GitHub repository.
2. Upload the contents of this project folder (not the ZIP file itself).
3. Confirm `.env`, `netlify.env`, and real credentials are not committed. The
   `.gitignore` excludes local environment files.
4. Do not publish the admin password, SMTP App Password, database password,
   session secret or encryption key in source code or screenshots.

## 3. Deploy the website

1. Create a Netlify account at https://app.netlify.com/.
2. Choose **Add new project** -> **Import an existing project** -> GitHub.
3. Select your ShostaBazar repository.
4. Build settings should be:
   - Base directory: leave blank
   - Build command: leave blank
   - Publish directory: `public`
   - Functions directory: `netlify/functions` (already set in `netlify.toml`)
5. Deploy once. The first deploy may fail because production environment variables
   are not configured yet; add them in the next step and redeploy.

## 4. Configure Netlify environment variables

In Netlify: **Project configuration -> Environment variables**. Add the variables
   below. `netlify.env.example` is a template; do not upload it as a secret file.

Required:

- `NODE_ENV=production`
- `APP_URL=https://YOUR-SITE.netlify.app` (replace with the actual Netlify URL)
- `COOKIE_SECURE=true`
- `TRUST_PROXY=0`
- `AWS_LAMBDA_JS_RUNTIME=nodejs22.x` (set in Netlify environment variables for the Functions runtime)
- `DEV_MAILBOX=false`
- `SESSION_SECRET` = unique random 96-character hex value
- `ENCRYPTION_KEY` = a different unique random 96-character hex value
- `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME=shostabazar`, `DB_SSL=true`
- `DB_POOL_SIZE=3`, `DB_CONNECT_RETRIES=3`
- `ADMIN_USERNAME`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`
- `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=465`, `SMTP_SECURE=true`, `SMTP_USER`,
  `SMTP_PASS`, `MAIL_FROM`
- `SEED_DEMO_DATA=false` (set `true` only if you want sample products)

Generate two separate secrets on your computer:

```bash
node -e "const c=require('crypto'); console.log('SESSION_SECRET='+c.randomBytes(48).toString('hex')); console.log('ENCRYPTION_KEY='+c.randomBytes(48).toString('hex'))"
```

Paste each generated value into its matching Netlify variable. Never reuse the
secrets previously exposed in chat or in old local `.env` files.

### Gmail App Password

1. Enable 2-Step Verification on the Gmail account.
2. Create an App Password in Google Account security settings.
3. Put the App Password in `SMTP_PASS`; use the Gmail address in `SMTP_USER` and
   `MAIL_FROM`. Do not use your normal Gmail password.

## 5. Redeploy and initialize

1. Save the environment variables and trigger **Deploys -> Trigger deploy -> Deploy
   site**.
2. The Netlify function initializes the schema on its first request. Open the site
   URL after deployment; the first request may take longer while tables are created.
3. If it returns a database error, inspect **Netlify -> Functions -> server -> logs**.
   Check the TiDB host, port, user, password, database name and TLS setting.
4. After the homepage loads, register a normal user and verify that the login OTP
   arrives by email. Then test logout, password reset and marketplace actions.
5. Sign in with the configured admin account and change the initial password if
   appropriate. Keep the admin credentials private.

## Important limits and caveats

- Netlify Free and TiDB Starter have quotas and service limits. Check their current
  pricing/usage pages; exceeding a free quota can stop requests or require payment.
- Netlify Functions have a synchronous execution limit. Large/slow requests may
  time out. This is suitable for a small course demo, not a high-traffic store.
- The app's rate limiter is in-memory and process-local. It is not a distributed
  rate limiter across multiple function instances.
- SMS requires a separately configured Twilio account and may not be free. Email
  OTP works through Gmail SMTP; SMS is optional.
- The destructive HTTP security test suite is for a disposable development database
  ending in `_test`. Do not run it against the live database.
- Full live HTTP integration testing has **not** been completed in this environment.
  After deployment, perform the manual smoke tests above before sharing the link.
