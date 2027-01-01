import nodemailer from 'nodemailer';
import { db } from '../db.js';
import { decryptSecret, escapeHtml, safeId } from '../config.js';

export function getNotificationSettings(includeSecret = false) {
  let row = db.prepare('SELECT * FROM notification_settings WHERE id = 1').get();
  if (!row) {
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO notification_settings (id, admin_emails, auto_ack_on_batch_complete, auto_ack_on_schedule_complete, smtp_enabled, smtp_host, smtp_port, smtp_secure, smtp_user, smtp_pass_enc, from_address, updated_at)
       VALUES (1, 'admin@prowlerhub.local', 1, 1, 0, '', 587, 0, '', '', 'prowler-alerts@prowlerhub.local', ?)`
    ).run(now);
    row = db.prepare('SELECT * FROM notification_settings WHERE id = 1').get();
  }
  return {
    admin_emails: row.admin_emails,
    auto_ack_on_batch_complete: Boolean(row.auto_ack_on_batch_complete),
    auto_ack_on_schedule_complete: Boolean(row.auto_ack_on_schedule_complete),
    smtp_enabled: Boolean(row.smtp_enabled),
    smtp_host: row.smtp_host,
    smtp_port: row.smtp_port,
    smtp_secure: Boolean(row.smtp_secure),
    smtp_user: row.smtp_user,
    has_smtp_password: Boolean(row.smtp_pass_enc),
    ...(includeSecret ? { smtp_pass: decryptSecret(row.smtp_pass_enc) } : {}),
    from_address: row.from_address,
    updated_at: row.updated_at,
  };
}

function parseRecipients(raw) {
  return String(raw || '')
    .split(/[;,]/)
    .map((e) => e.trim())
    .filter((e) => e && e.includes('@'));
}

export async function sendEmailNotification({ batchId = null, subject, htmlBody, textBody, recipientsOverride = null }) {
  const settings = getNotificationSettings(true);
  const recipients = recipientsOverride ? parseRecipients(recipientsOverride) : parseRecipients(settings.admin_emails);
  const logId = safeId('mail');
  const now = new Date().toISOString();

  if (recipients.length === 0) {
    db.prepare(
      `INSERT INTO email_logs (id, batch_id, recipients, subject, delivery_mode, status, details, body_preview, sent_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(logId, batchId, '', subject, 'NONE', 'SKIPPED', 'No valid admin email ID configured', (textBody || '').slice(0, 600), now);
    return { status: 'SKIPPED', details: 'No valid admin email ID configured', id: logId };
  }

  if (!settings.smtp_enabled || !settings.smtp_host) {
    const details = 'SMTP not enabled/configured yet — acknowledgement logged for audit & preview.';
    db.prepare(
      `INSERT INTO email_logs (id, batch_id, recipients, subject, delivery_mode, status, details, body_preview, sent_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(logId, batchId, recipients.join(', '), subject, 'LOGGED_DEMO', 'SIMULATED', details, (textBody || '').slice(0, 1200), now);
    return { status: 'SIMULATED', delivery_mode: 'LOGGED_DEMO', recipients, details, id: logId };
  }

  try {
    const port = Number(settings.smtp_port) || 587;
    const transporter = nodemailer.createTransport({
      host: settings.smtp_host,
      port,
      secure: port === 465 ? true : port === 587 ? false : Boolean(settings.smtp_secure),
      connectionTimeout: 10000,
      greetingTimeout: 10000,
      socketTimeout: 15000,
      auth: settings.smtp_user
        ? {
            user: settings.smtp_user,
            pass: settings.smtp_pass || '',
          }
        : undefined,
    });

    const info = await transporter.sendMail({
      from: settings.from_address || settings.smtp_user,
      to: recipients.join(', '),
      subject,
      text: textBody,
      html: htmlBody,
    });

    db.prepare(
      `INSERT INTO email_logs (id, batch_id, recipients, subject, delivery_mode, status, details, body_preview, sent_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(logId, batchId, recipients.join(', '), subject, 'SMTP', 'SENT', `MessageId: ${info.messageId}`, (textBody || '').slice(0, 1200), now);
    return { status: 'SENT', delivery_mode: 'SMTP', recipients, messageId: info.messageId, id: logId };
  } catch (err) {
    db.prepare(
      `INSERT INTO email_logs (id, batch_id, recipients, subject, delivery_mode, status, details, body_preview, sent_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(logId, batchId, recipients.join(', '), subject, 'SMTP', 'FAILED', err.message, (textBody || '').slice(0, 1200), now);
    return { status: 'FAILED', delivery_mode: 'SMTP', recipients, error: err.message, id: logId };
  }
}

export async function sendBatchAcknowledgementEmail(batch, completedScans) {
  const totalCrit = completedScans.reduce((s, x) => s + (x.critical_count || 0), 0);
  const totalHigh = completedScans.reduce((s, x) => s + (x.high_count || 0), 0);
  const totalMed = completedScans.reduce((s, x) => s + (x.medium_count || 0), 0);
  const totalLow = completedScans.reduce((s, x) => s + (x.low_count || 0), 0);

  const clientIds = [...new Set(completedScans.map((s) => s.client_id))];
  const clientNames = clientIds
    .map((cid) => db.prepare('SELECT name FROM clients WHERE id = ?').get(cid)?.name || cid)
    .join(', ');

  const subject = `[Shellkode Security Audit] Scan Completed Acknowledgement — ${batch.name} (${totalCrit} Critical, ${totalHigh} High)`;

  const rowsHtml = completedScans
    .map((s) => {
      const cname = db.prepare('SELECT name FROM clients WHERE id = ?').get(s.client_id)?.name || s.client_id;
      return `<tr>
        <td style="padding:8px;border:1px solid #cbd5e1;">${escapeHtml(cname)}</td>
        <td style="padding:8px;border:1px solid #cbd5e1;">${escapeHtml(s.account_name)} (${escapeHtml(s.account_id)})</td>
        <td style="padding:8px;border:1px solid #cbd5e1;color:#dc2626;font-weight:bold;">${escapeHtml(s.critical_count)}</td>
        <td style="padding:8px;border:1px solid #cbd5e1;color:#ea580c;font-weight:bold;">${escapeHtml(s.high_count)}</td>
        <td style="padding:8px;border:1px solid #cbd5e1;">${escapeHtml(s.medium_count)}</td>
        <td style="padding:8px;border:1px solid #cbd5e1;">${escapeHtml(s.low_count)}</td>
        <td style="padding:8px;border:1px solid #cbd5e1;font-weight:bold;">${escapeHtml(s.security_score)}%</td>
        <td style="padding:8px;border:1px solid #cbd5e1;">${escapeHtml(s.status)}</td>
      </tr>`;
    })
    .join('');

  const htmlBody = `
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:780px;margin:0 auto;color:#0f172a;">
      <div style="background:linear-gradient(135deg,#090d16,#1e1b4b);color:#fff;padding:20px 24px;border-radius:10px 10px 0 0;">
        <h2 style="margin:0;font-size:18px;">Shellkode Security Audit Scan Acknowledgement</h2>
        <p style="margin:6px 0 0;font-size:13px;color:#cbd5e1;">Batch: ${escapeHtml(batch.name)} · Trigger: ${escapeHtml(batch.trigger_type)} · Completed: ${escapeHtml(batch.completed_at)}</p>
      </div>
      <div style="border:1px solid #e2e8f0;border-top:none;padding:20px 24px;border-radius:0 0 10px 10px;background:#fff;">
        <p style="margin-top:0;">All reports have been generated and are ready for download (<strong>XLSX</strong>, <strong>Single-Account HTML</strong>, and <strong>Consolidated Multi-Account Client HTML</strong>).</p>
        <p><strong>Clients Covered:</strong> ${escapeHtml(clientNames || 'N/A')}<br/>
           <strong>Total Accounts Scanned:</strong> ${escapeHtml(batch.completed_accounts)}/${escapeHtml(batch.total_accounts)} (${escapeHtml(batch.failed_accounts)} failed)<br/>
           <strong>Aggregate Findings:</strong> ${escapeHtml(totalCrit)} Critical · ${escapeHtml(totalHigh)} High · ${escapeHtml(totalMed)} Medium · ${escapeHtml(totalLow)} Low</p>
        <table style="width:100%;border-collapse:collapse;font-size:12px;margin-top:12px;">
          <thead>
            <tr style="background:#f1f5f9;">
              <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Client</th>
              <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Account</th>
              <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Critical</th>
              <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">High</th>
              <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Medium</th>
              <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Low</th>
              <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Score</th>
              <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Status</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    </div>`;

  const textBody = [
    `Prowler Security Scan Acknowledgement`,
    `Batch: ${batch.name} (${batch.trigger_type})`,
    `Clients: ${clientNames}`,
    `Accounts: ${batch.completed_accounts}/${batch.total_accounts} completed (${batch.failed_accounts} failed)`,
    `Summary: ${totalCrit} Critical | ${totalHigh} High | ${totalMed} Medium | ${totalLow} Low`,
    `Completed At: ${batch.completed_at}`,
    ...completedScans.map((s) => `- ${s.account_name} (${s.account_id}): C=${s.critical_count}, H=${s.high_count}, M=${s.medium_count}, L=${s.low_count}, Score=${s.security_score}%`),
  ].join('\n');

  return sendEmailNotification({
    batchId: batch.id,
    subject,
    htmlBody,
    textBody,
  });
}
