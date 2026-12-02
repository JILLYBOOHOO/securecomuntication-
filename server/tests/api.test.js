const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.ENCRYPTION_KEY = crypto.randomBytes(32).toString('hex');
process.env.ADMIN_SECRET = 'test-super-secret-admin-key';
process.env.FRONTEND_URL = 'https://secure-portal.example.com';

const { encryptSecret, decryptSecret } = require('../crypto');
const { createApp } = require('../app');

/**
 * Minimal in-memory PostgreSQL mock matching the exact parameterized tagged-template
 * queries issued by server/app.js against Neon.
 */
function createMockSql() {
  let nextId = 1;
  const rows = new Map();

  function sql(strings, ...values) {
    const query = strings.join('?').replace(/\s+/g, ' ').trim();

    if (query.startsWith('INSERT INTO secure_messages')) {
      const [
        recipient_email,
        subject,
        encrypted_secret,
        iv,
        auth_tag,
        invite_token,
        expires_at,
      ] = values;
      const id = nextId++;
      const row = {
        id,
        recipient_email,
        subject,
        encrypted_secret,
        iv,
        auth_tag,
        invite_token,
        password_hash: null,
        expires_at,
        created_at: new Date().toISOString(),
      };
      rows.set(id, row);
      return Promise.resolve([{ id: row.id, expires_at: row.expires_at }]);
    }

    if (query.startsWith('SELECT id, password_hash, expires_at FROM secure_messages')) {
      const [id] = values;
      const row = rows.get(id);
      if (!row || new Date(row.expires_at).getTime() <= Date.now()) {
        return Promise.resolve([]);
      }
      return Promise.resolve([
        { id: row.id, password_hash: row.password_hash, expires_at: row.expires_at },
      ]);
    }

    if (query.startsWith('SELECT id, recipient_email, subject, encrypted_secret')) {
      const [id] = values;
      const row = rows.get(id);
      if (!row || new Date(row.expires_at).getTime() <= Date.now()) {
        return Promise.resolve([]);
      }
      return Promise.resolve([{ ...row }]);
    }

    if (query.startsWith('SELECT id, recipient_email, password_hash FROM secure_messages')) {
      const [id] = values;
      const row = rows.get(id);
      return Promise.resolve(row ? [{ ...row }] : []);
    }

    if (query.startsWith('UPDATE secure_messages SET password_hash')) {
      const [passwordHash, id, inviteToken] = values;
      const row = rows.get(id);
      if (
        !row ||
        row.password_hash !== null ||
        row.invite_token !== inviteToken ||
        new Date(row.expires_at).getTime() <= Date.now()
      ) {
        return Promise.resolve([]);
      }
      row.password_hash = passwordHash;
      row.invite_token = null;
      return Promise.resolve([{ ...row }]);
    }

    if (query.startsWith('DELETE FROM secure_messages')) {
      const [id] = values;
      rows.delete(id);
      return Promise.resolve([]);
    }

    throw new Error(`Unexpected mock SQL query: ${query}`);
  }

  sql._rows = rows;
  return sql;
}

describe('AES-256-GCM crypto helpers', () => {
  it('encrypts and decrypts secret text with unique IVs and auth tags', () => {
    const secret = 'api_key_51NzExampleSecretKey9876543210';
    const enc1 = encryptSecret(secret);
    const enc2 = encryptSecret(secret);

    assert.notEqual(enc1.encryptedSecret, secret);
    assert.notEqual(enc1.iv, enc2.iv);
    assert.equal(decryptSecret(enc1), secret);
    assert.equal(decryptSecret(enc2), secret);
  });

  it('rejects tampered ciphertext via GCM auth tag verification', () => {
    const enc = encryptSecret('top-secret-api-key');
    const tampered = {
      ...enc,
      encryptedSecret:
        (enc.encryptedSecret[0] === 'a' ? 'b' : 'a') + enc.encryptedSecret.slice(1),
    };
    assert.throws(() => decryptSecret(tampered));
  });
});

describe('Secure Messages API end-to-end flow', () => {
  let server;
  let baseUrl;
  let mockSql;
  let sentEmails;

  before(async () => {
    mockSql = createMockSql();
    sentEmails = [];

    const app = createApp({
      getSql: () => mockSql,
      sendInviteEmail: async (payload) => {
        sentEmails.push(payload);
        return { messageId: 'mock-msg-id', dryRun: false };
      },
    });

    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('rejects unauthorized send requests without valid x-admin-key', async () => {
    const res = await fetch(`${baseUrl}/api/secure-messages/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-admin-key': 'wrong-key' },
      body: JSON.stringify({
        recipientEmail: 'alice@example.com',
        subject: 'Production API Key',
        secretText: 'api_key_secret',
      }),
    });
    assert.equal(res.status, 401);
  });

  it('supports send -> status -> activate -> status -> unlock -> burn lifecycle', async () => {
    // 1. Send message
    const sendRes = await fetch(`${baseUrl}/api/secure-messages/send`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-admin-key': process.env.ADMIN_SECRET,
      },
      body: JSON.stringify({
        recipientEmail: 'recipient@example.com',
        subject: 'Production API Secret',
        secretText: 'api_key_super_secret_12345',
        expiresInDays: 30,
      }),
    });
    assert.equal(sendRes.status, 201);
    const sendData = await sendRes.json();
    assert.ok(sendData.id);
    assert.ok(sendData.portalLink.startsWith('https://secure-portal.example.com/secure-portal?id='));
    assert.equal(sentEmails.length, 1);

    const parsedUrl = new URL(sendData.portalLink);
    const id = parsedUrl.searchParams.get('id');
    const token = parsedUrl.searchParams.get('token');
    assert.equal(token.length, 64);

    // Ensure secret is encrypted at rest in DB
    const storedRow = mockSql._rows.get(Number(id));
    assert.notEqual(storedRow.encrypted_secret, 'api_key_super_secret_12345');
    assert.equal(storedRow.password_hash, null);

    // 2. Check status before activation
    const statusBefore = await fetch(`${baseUrl}/api/secure-messages/status/${id}`);
    assert.equal(statusBefore.status, 200);
    const statusBeforeJson = await statusBefore.json();
    assert.equal(statusBeforeJson.exists, true);
    assert.equal(statusBeforeJson.isActivated, false);
    assert.ok(statusBeforeJson.expiresAt);

    // 3. Reject activation with wrong email
    const badActivate = await fetch(`${baseUrl}/api/secure-messages/activate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id,
        token,
        email: 'attacker@example.com',
        password: 'MyPortalPassword!',
      }),
    });
    assert.equal(badActivate.status, 401);

    // 4. Activate with correct email + token
    const activateRes = await fetch(`${baseUrl}/api/secure-messages/activate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id,
        token,
        email: 'Recipient@Example.com',
        password: 'MyPortalPassword!',
      }),
    });
    assert.equal(activateRes.status, 200);
    const activateData = await activateRes.json();
    assert.equal(activateData.subject, 'Production API Secret');
    assert.equal(activateData.secretText, 'api_key_super_secret_12345');
    assert.ok(activateData.burnToken);

    // Confirm invite_token cleared & password_hash saved
    assert.equal(mockSql._rows.get(Number(id)).invite_token, null);
    assert.ok(mockSql._rows.get(Number(id)).password_hash.startsWith('$2'));

    // 5. Status after activation
    const statusAfter = await fetch(`${baseUrl}/api/secure-messages/status/${id}`);
    assert.equal(statusAfter.status, 200);
    const statusAfterJson = await statusAfter.json();
    assert.equal(statusAfterJson.exists, true);
    assert.equal(statusAfterJson.isActivated, true);

    // 6. Re-activation must be rejected
    const replayActivate = await fetch(`${baseUrl}/api/secure-messages/activate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id,
        token,
        email: 'recipient@example.com',
        password: 'AnotherPassword!',
      }),
    });
    assert.equal(replayActivate.status, 409);

    // 7. Unlock with wrong password fails
    const badUnlock = await fetch(`${baseUrl}/api/secure-messages/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id,
        email: 'recipient@example.com',
        password: 'WrongPassword',
      }),
    });
    assert.equal(badUnlock.status, 401);

    // 8. Unlock with correct email + password succeeds
    const unlockRes = await fetch(`${baseUrl}/api/secure-messages/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id,
        email: 'recipient@example.com',
        password: 'MyPortalPassword!',
      }),
    });
    assert.equal(unlockRes.status, 200);
    const unlockData = await unlockRes.json();
    assert.equal(unlockData.secretText, 'api_key_super_secret_12345');

    // 9. Unauthorized delete rejected
    const badDel = await fetch(`${baseUrl}/api/secure-messages/${id}`, {
      method: 'DELETE',
    });
    assert.equal(badDel.status, 401);

    // 10. Burn / Delete with burnToken succeeds
    const delRes = await fetch(`${baseUrl}/api/secure-messages/${id}`, {
      method: 'DELETE',
      headers: { 'x-burn-token': unlockData.burnToken },
    });
    assert.equal(delRes.status, 200);

    // 11. Status after burn returns 404 exists: false
    const statusDeleted = await fetch(`${baseUrl}/api/secure-messages/status/${id}`);
    assert.equal(statusDeleted.status, 404);
    const statusDeletedJson = await statusDeleted.json();
    assert.equal(statusDeletedJson.exists, false);
  });
});
