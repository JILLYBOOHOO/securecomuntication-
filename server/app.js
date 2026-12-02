require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcrypt');

const { getSql } = require('./db');
const { sendInviteEmail } = require('./mailer');
const {
  encryptSecret,
  decryptSecret,
  generateInviteToken,
  safeEqual,
  createBurnToken,
  verifyBurnToken,
} = require('./crypto');

const BCRYPT_ROUNDS = 12;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function parsePositiveIntId(rawId) {
  const str = String(rawId ?? '').trim();
  if (!/^\d+$/.test(str)) {
    return null;
  }
  const num = Number(str);
  if (!Number.isSafeInteger(num) || num <= 0) {
    return null;
  }
  return num;
}

function getFrontendBaseUrl(req) {
  const configured = process.env.FRONTEND_URL?.trim();
  if (configured) {
    return configured.replace(/\/+$/, '');
  }
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'http';
  const host = req.headers['x-forwarded-host'] || req.get('host');
  return `${proto}://${host}`;
}

function isValidAdminRequest(req) {
  const expected = process.env.ADMIN_SECRET;
  const provided = req.headers['x-admin-key'];
  if (!expected || typeof provided !== 'string') {
    return false;
  }
  return safeEqual(provided, expected);
}

function createApp(overrides = {}) {
  const app = express();
  const resolveSql = overrides.getSql || getSql;
  const resolveMailer = overrides.sendInviteEmail || sendInviteEmail;

  app.use(helmet());
  app.use(
    cors({
      origin: process.env.FRONTEND_URL
        ? [process.env.FRONTEND_URL.replace(/\/+$/, ''), 'http://localhost:4200']
        : true,
      methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'x-admin-key', 'x-burn-token'],
    })
  );
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'secure-communication-portal' });
  });

  /**
   * POST /api/secure-messages/send
   * Validates x-admin-key, encrypts secretText with AES-256-GCM, generates a 32-byte
   * hex invite_token, inserts into secure_messages, and emails the portal URL.
   */
  app.post('/api/secure-messages/send', async (req, res) => {
    try {
      if (!process.env.ADMIN_SECRET) {
        return res.status(500).json({ error: 'Server ADMIN_SECRET is not configured.' });
      }
      if (!isValidAdminRequest(req)) {
        return res.status(401).json({ error: 'Invalid or missing x-admin-key header.' });
      }

      const recipientEmail = String(req.body?.recipientEmail || '').trim().toLowerCase();
      const subject = String(req.body?.subject || '').trim();
      const secretText = typeof req.body?.secretText === 'string' ? req.body.secretText : '';
      const rawDays = req.body?.expiresInDays ?? 7;
      const expiresInDays = Number(rawDays);

      if (!EMAIL_REGEX.test(recipientEmail) || recipientEmail.length > 255) {
        return res.status(400).json({ error: 'A valid recipient email address is required.' });
      }
      if (!subject || subject.length > 255) {
        return res.status(400).json({ error: 'Subject is required (max 255 characters).' });
      }
      if (!secretText.trim()) {
        return res.status(400).json({ error: 'Secret message or API key is required.' });
      }
      if (!Number.isFinite(expiresInDays) || expiresInDays <= 0 || expiresInDays > 365) {
        return res.status(400).json({ error: 'expiresInDays must be between 1 and 365.' });
      }

      const { encryptedSecret, iv, authTag } = encryptSecret(secretText);
      const inviteToken = generateInviteToken();
      const expiresAt = new Date(Date.now() + expiresInDays * 24 * 60 * 60 * 1000).toISOString();

      const sql = resolveSql();
      const rows = await sql`
        INSERT INTO secure_messages (
          recipient_email,
          subject,
          encrypted_secret,
          iv,
          auth_tag,
          invite_token,
          expires_at
        )
        VALUES (
          ${recipientEmail},
          ${subject},
          ${encryptedSecret},
          ${iv},
          ${authTag},
          ${inviteToken},
          ${expiresAt}
        )
        RETURNING id, expires_at
      `;

      const inserted = rows[0];
      const baseUrl = getFrontendBaseUrl(req);
      const portalLink = `${baseUrl}/secure-portal?id=${inserted.id}&token=${inviteToken}`;

      let emailResult = { dryRun: false };
      try {
        emailResult = await resolveMailer({
          to: recipientEmail,
          subject,
          portalLink,
          expiresAt: inserted.expires_at,
        });
      } catch (mailError) {
        // Roll back the created message if email delivery fails so no orphan token remains
        await sql`DELETE FROM secure_messages WHERE id = ${inserted.id}`.catch(() => {});
        console.error('Failed to send invite email:', mailError);
        return res.status(502).json({
          error: 'Failed to deliver invite email via SMTP. Message was not saved.',
          details: process.env.NODE_ENV === 'production' ? undefined : mailError.message,
        });
      }

      return res.status(201).json({
        id: inserted.id,
        portalLink,
        expiresAt: inserted.expires_at,
        emailSent: !emailResult.dryRun,
        dryRun: Boolean(emailResult.dryRun),
      });
    } catch (err) {
      console.error('Error in POST /api/secure-messages/send:', err);
      return res.status(500).json({ error: 'Internal server error while creating secure message.' });
    }
  });

  /**
   * GET /api/secure-messages/status/:id
   * Returns { exists: true, isActivated: password_hash !== null, expiresAt } if valid and unexpired.
   */
  app.get('/api/secure-messages/status/:id', async (req, res) => {
    try {
      const id = parsePositiveIntId(req.params.id);
      if (!id) {
        return res.status(404).json({
          exists: false,
          isActivated: false,
          error: 'Invalid message identifier.',
        });
      }

      const sql = resolveSql();
      const rows = await sql`
        SELECT id, password_hash, expires_at
        FROM secure_messages
        WHERE id = ${id} AND expires_at > NOW()
        LIMIT 1
      `;

      if (!rows || rows.length === 0) {
        return res.status(404).json({
          exists: false,
          isActivated: false,
          error: 'Secure message not found or has expired.',
        });
      }

      const row = rows[0];
      return res.status(200).json({
        exists: true,
        isActivated: row.password_hash !== null,
        expiresAt: row.expires_at,
      });
    } catch (err) {
      console.error('Error in GET /api/secure-messages/status/:id:', err);
      return res.status(500).json({ error: 'Internal server error while checking message status.' });
    }
  });

  /**
   * POST /api/secure-messages/activate
   * Verifies id + invite_token while password_hash IS NULL, hashes password with bcrypt,
   * updates password_hash, sets invite_token = NULL, and decrypts/returns { subject, secretText, expiresAt }.
   */
  app.post('/api/secure-messages/activate', async (req, res) => {
    try {
      const id = parsePositiveIntId(req.body?.id);
      const token = String(req.body?.token ?? req.body?.invite_token ?? '').trim();
      const email = String(req.body?.email || '').trim().toLowerCase();
      const password = typeof req.body?.password === 'string' ? req.body.password : '';

      if (!id) {
        return res.status(400).json({ error: 'A valid message ID is required.' });
      }
      if (!token) {
        return res.status(400).json({ error: 'Invite token is required to activate this message.' });
      }
      if (!EMAIL_REGEX.test(email)) {
        return res.status(400).json({ error: 'A valid email address is required.' });
      }
      if (!password || password.length > 72) {
        return res.status(400).json({ error: 'A portal password is required (max 72 characters).' });
      }

      const sql = resolveSql();
      const rows = await sql`
        SELECT id, recipient_email, subject, encrypted_secret, iv, auth_tag,
               invite_token, password_hash, expires_at
        FROM secure_messages
        WHERE id = ${id} AND expires_at > NOW()
        LIMIT 1
      `;

      if (!rows || rows.length === 0) {
        return res.status(404).json({ error: 'Secure message not found or has expired.' });
      }

      const row = rows[0];

      if (row.password_hash !== null) {
        return res.status(409).json({
          error: 'This message has already been activated. Please sign in with your portal password.',
        });
      }

      const tokenValid = row.invite_token && safeEqual(token, row.invite_token);
      const emailValid = safeEqual(email, String(row.recipient_email).trim().toLowerCase());

      if (!tokenValid || !emailValid) {
        return res.status(401).json({
          error: 'Invalid email address or activation link.',
        });
      }

      const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

      const updated = await sql`
        UPDATE secure_messages
        SET password_hash = ${passwordHash}, invite_token = NULL
        WHERE id = ${id}
          AND password_hash IS NULL
          AND invite_token = ${row.invite_token}
          AND expires_at > NOW()
        RETURNING id, recipient_email, subject, encrypted_secret, iv, auth_tag, expires_at
      `;

      if (!updated || updated.length === 0) {
        return res.status(409).json({
          error: 'This message was already activated or has expired.',
        });
      }

      const activated = updated[0];
      const secretText = decryptSecret({
        encryptedSecret: activated.encrypted_secret,
        iv: activated.iv,
        authTag: activated.auth_tag,
      });

      const burnToken = createBurnToken(activated.id, activated.recipient_email);

      return res.status(200).json({
        subject: activated.subject,
        secretText,
        expiresAt: activated.expires_at,
        burnToken,
      });
    } catch (err) {
      console.error('Error in POST /api/secure-messages/activate:', err);
      return res.status(500).json({ error: 'Internal server error while activating message.' });
    }
  });

  /**
   * POST /api/secure-messages/unlock
   * Verifies email and password via bcrypt.compare, and decrypts/returns { subject, secretText, expiresAt }.
   */
  app.post('/api/secure-messages/unlock', async (req, res) => {
    try {
      const id = parsePositiveIntId(req.body?.id);
      const email = String(req.body?.email || '').trim().toLowerCase();
      const password = typeof req.body?.password === 'string' ? req.body.password : '';

      if (!id) {
        return res.status(400).json({ error: 'A valid message ID is required.' });
      }
      if (!EMAIL_REGEX.test(email) || !password) {
        return res.status(400).json({ error: 'Email address and password are required.' });
      }

      const sql = resolveSql();
      const rows = await sql`
        SELECT id, recipient_email, subject, encrypted_secret, iv, auth_tag,
               password_hash, expires_at
        FROM secure_messages
        WHERE id = ${id} AND expires_at > NOW()
        LIMIT 1
      `;

      if (!rows || rows.length === 0) {
        return res.status(404).json({ error: 'Secure message not found or has expired.' });
      }

      const row = rows[0];

      if (!row.password_hash) {
        return res.status(400).json({
          error: 'This message has not been activated yet. Use your invite link to set a password.',
        });
      }

      const emailMatches = safeEqual(email, String(row.recipient_email).trim().toLowerCase());
      const passwordMatches = await bcrypt.compare(password, row.password_hash);

      if (!emailMatches || !passwordMatches) {
        return res.status(401).json({ error: 'Invalid email address or password.' });
      }

      const secretText = decryptSecret({
        encryptedSecret: row.encrypted_secret,
        iv: row.iv,
        authTag: row.auth_tag,
      });

      const burnToken = createBurnToken(row.id, row.recipient_email);

      return res.status(200).json({
        subject: row.subject,
        secretText,
        expiresAt: row.expires_at,
        burnToken,
      });
    } catch (err) {
      console.error('Error in POST /api/secure-messages/unlock:', err);
      return res.status(500).json({ error: 'Internal server error while unlocking message.' });
    }
  });

  /**
   * DELETE /api/secure-messages/:id
   * Permanently deletes the row when the recipient clicks "Burn / Delete Message Now".
   * Authorized via the recipient's x-burn-token (issued on activate/unlock), x-admin-key,
   * or recipient email + password in the request body.
   */
  app.delete('/api/secure-messages/:id', async (req, res) => {
    try {
      const id = parsePositiveIntId(req.params.id);
      if (!id) {
        return res.status(400).json({ error: 'Invalid message identifier.' });
      }

      const sql = resolveSql();
      const rows = await sql`
        SELECT id, recipient_email, password_hash
        FROM secure_messages
        WHERE id = ${id}
        LIMIT 1
      `;

      if (!rows || rows.length === 0) {
        return res.status(404).json({ error: 'Secure message not found or already deleted.' });
      }

      const row = rows[0];
      const burnTokenHeader = req.headers['x-burn-token'];
      let authorized = false;

      if (isValidAdminRequest(req)) {
        authorized = true;
      } else if (
        typeof burnTokenHeader === 'string' &&
        verifyBurnToken(burnTokenHeader, row.id, row.recipient_email)
      ) {
        authorized = true;
      } else if (req.body?.email && req.body?.password && row.password_hash) {
        const emailMatches = safeEqual(
          String(req.body.email).trim().toLowerCase(),
          String(row.recipient_email).trim().toLowerCase()
        );
        const passwordMatches = await bcrypt.compare(
          String(req.body.password),
          row.password_hash
        );
        authorized = emailMatches && passwordMatches;
      }

      if (!authorized) {
        return res.status(401).json({
          error: 'Authentication required to permanently delete this message.',
        });
      }

      await sql`DELETE FROM secure_messages WHERE id = ${id}`;

      return res.status(200).json({
        deleted: true,
        id,
        message: 'Secure message has been permanently burned and deleted.',
      });
    } catch (err) {
      console.error('Error in DELETE /api/secure-messages/:id:', err);
      return res.status(500).json({ error: 'Internal server error while deleting message.' });
    }
  });

  return app;
}

module.exports = { createApp };
