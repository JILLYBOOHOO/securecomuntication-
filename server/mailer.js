const nodemailer = require('nodemailer');

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function createTransporter() {
  if (process.env.SMTP_DRY_RUN === 'true') {
    return nodemailer.createTransport({ jsonTransport: true });
  }

  const host = process.env.SMTP_HOST;
  const port = Number(process.env.SMTP_PORT || 587);
  const secure = process.env.SMTP_SECURE === 'true' || port === 465;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;

  if (!host) {
    throw new Error(
      'SMTP_HOST is not configured. Set SMTP_* variables in .env (or SMTP_DRY_RUN=true for local testing).'
    );
  }

  return nodemailer.createTransport({
    host,
    port,
    secure,
    auth: user && pass ? { user, pass } : undefined,
  });
}

async function sendInviteEmail({ to, subject, portalLink, expiresAt }) {
  const transporter = createTransporter();
  const from =
    process.env.SMTP_FROM || process.env.SMTP_USER || 'no-reply@secure-portal.local';

  const formattedExpiry = new Date(expiresAt).toUTCString();
  const safeSubject = escapeHtml(subject);
  const safeLink = escapeHtml(portalLink);
  const safeExpiry = escapeHtml(formattedExpiry);

  const text = [
    'SECURE PORTAL — Encrypted Message Notification',
    '',
    `Subject: ${subject}`,
    'You have been sent an encrypted message via Secure Communication.',
    '',
    `Open your secure message: ${portalLink}`,
    '',
    `This message expires on: ${formattedExpiry}`,
    'You will be asked to verify your email address and create a portal password to unlock it.',
  ].join('\n');

  const html = `
    <div style="background-color:#060707;padding:36px 16px;font-family:Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;color:#f3f4f6;">
      <div style="max-width:520px;margin:0 auto;background:#111210;border:1.5px solid #4ade80;border-radius:10px;padding:32px 28px;">
        <div style="font-size:18px;font-weight:700;letter-spacing:0.06em;margin-bottom:20px;">
          <span style="color:#e6c670;">SECURE</span> <span style="color:#f5f5f4;">PORTAL</span>
        </div>
        <h1 style="margin:0 0 8px;font-size:22px;color:#e6c670;font-weight:600;">
          You Have a Secure Encrypted Message
        </h1>
        <p style="margin:0 0 20px;font-size:14px;line-height:1.55;color:#9ca39e;">
          You have been sent an encrypted message via Secure Communication.
        </p>
        <div style="background:rgba(156,122,28,0.16);border:1px solid rgba(212,175,55,0.35);border-radius:7px;padding:14px 16px;margin-bottom:22px;">
          <div style="font-size:12px;text-transform:uppercase;letter-spacing:0.05em;color:#e6c670;margin-bottom:4px;">Subject</div>
          <div style="font-size:15px;font-weight:600;color:#f3f4f6;">${safeSubject}</div>
          <div style="font-size:12px;color:#d6cbb0;margin-top:8px;">Expires: ${safeExpiry}</div>
        </div>
        <a href="${safeLink}" style="display:inline-block;width:100%;box-sizing:border-box;text-align:center;padding:14px 20px;border-radius:6px;background:linear-gradient(180deg,#ecd078 0%,#c89d28 52%,#a67f18 100%);color:#11110e;font-size:14px;font-weight:700;letter-spacing:0.04em;text-decoration:none;text-transform:uppercase;">
          Open Secure Message
        </a>
        <p style="margin:20px 0 0;font-size:12px;line-height:1.5;color:#9ca39e;word-break:break-all;">
          If the button does not work, copy and paste this link into your browser:<br />
          <a href="${safeLink}" style="color:#4ade80;">${safeLink}</a>
        </p>
      </div>
    </div>
  `;

  const info = await transporter.sendMail({
    from,
    to,
    subject: `[Secure Portal] ${subject}`,
    text,
    html,
  });

  return {
    messageId: info.messageId,
    dryRun: process.env.SMTP_DRY_RUN === 'true',
  };
}

module.exports = { sendInviteEmail };
