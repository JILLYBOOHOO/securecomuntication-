# Secure Communication Portal

Full-stack web application for securely sharing API keys and sensitive secrets with recipients via encrypted email links, built with **Angular 19**, **Node.js + Express** (Vercel Serverless Functions), and **PostgreSQL on Neon** (`@neondatabase/serverless`).

## Features

- **AES-256-GCM Encryption at Rest:** Every secret is encrypted with a unique 12-byte IV and GCM authentication tag using `ENCRYPTION_KEY`.
- **One-Time Invite Activation:** Recipients receive a link (`${FRONTEND_URL}/secure-portal?id=${id}&token=${invite_token}`), verify their email, and set a portal password hashed with `bcrypt` (`12` rounds). The invite token is immediately cleared (`invite_token = NULL`).
- **Returning Sign-In:** Subsequent visits to `/secure-portal?id=${id}` automatically switch to **"Sign In to View Secure Message"**.
- **Masked Secret Reveal & Burn-on-Demand:** Unlocked secrets stay masked until revealed, offer one-click **"Copy API Key"**, show the expiration timestamp, and support permanent deletion via **"Burn / Delete Message Now"**.
- **Admin Sender Console (`/admin/send-secret`):** Protected by `x-admin-key` (`ADMIN_SECRET`), supports 1 / 7 / 30 / 76 day expirations, emails the invite via Nodemailer, and displays the generated portal link for confirmation.

## Project Structure

```text
├── api/
│   └── index.js                # Vercel serverless Express entry point (no app.listen in prod)
├── server/
│   ├── app.js                  # Express app & /api/secure-messages/* routes
│   ├── crypto.js               # AES-256-GCM encryption/decryption & HMAC burn tokens
│   ├── db.js                   # @neondatabase/serverless neon(DATABASE_URL) client
│   ├── mailer.js               # Nodemailer invite email sender
│   └── tests/api.test.js       # Automated API & crypto test suite
├── frontend/                   # Angular 19 SPA (/secure-portal & /admin/send-secret)
├── schema.sql                  # Neon PostgreSQL table definition
├── vercel.json                 # Routes /api/* to api/index.js & SPA routes to Angular build
├── .env.example                # Required environment variables
└── package.json                # Backend dependencies & workspace scripts
```

## Setup

### 1. Initialize Neon Database
Run `schema.sql` against your Neon PostgreSQL database (via the Neon SQL Editor or `psql`):

```bash
psql "$DATABASE_URL" -f schema.sql
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

Generate a 32-byte hex `ENCRYPTION_KEY`:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

### 3. Run Locally
Install dependencies:

```bash
npm install
npm --prefix frontend install
```

Start the Express API (port `3000`) and Angular dev server (port `4200` with `/api` proxy) in two terminals:

```bash
npm run dev:api
npm run dev:frontend
```

- Admin console: `http://localhost:4200/admin/send-secret`
- Recipient portal: `http://localhost:4200/secure-portal?id=<id>&token=<token>`

### 4. Run Tests & Production Build

```bash
npm run test:api
npm run build
```

## Deploying to Vercel

1. Push the repository to GitHub/GitLab/Bitbucket and import it into Vercel.
2. Add all environment variables from `.env.example` in **Vercel Project Settings -> Environment Variables** (`DATABASE_URL`, `ENCRYPTION_KEY`, `ADMIN_SECRET`, `FRONTEND_URL`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`).
3. `vercel.json` automatically installs root + frontend dependencies, builds Angular to `frontend/dist/secure-portal/browser`, routes `/api/*` to `api/index.js`, and serves all other routes from the Angular SPA.
