import fs from 'node:fs';
import path from 'node:path';
import { db } from './db.js';
import { encryptSecret, hashPassword, maskSecret, REPORTS_DIR } from './config.js';
import { generateDemoFindings } from './services/demoFindings.js';
import { saveScanAndGenerateReports, regenerateClientConsolidatedReport } from './services/scanner.js';
import { getNotificationSettings, sendBatchAcknowledgementEmail } from './services/mailer.js';
import { getNextRunPreview } from './services/scheduler.js';

export function removeLegacyDemoUnominda() {
  try {
    // Delete generated demo report files belonging to cli_unominda if present
    const client = db.prepare(`SELECT consolidated_html_path FROM clients WHERE id = 'cli_unominda'`).get();
    if (client?.consolidated_html_path) {
      const full = path.join(REPORTS_DIR, path.basename(client.consolidated_html_path));
      if (fs.existsSync(full)) fs.rmSync(full, { force: true });
    }
    const scans = db.prepare(`SELECT xlsx_path, html_path FROM scans WHERE client_id = 'cli_unominda'`).all();
    for (const s of scans) {
      for (const f of [s.xlsx_path, s.html_path]) {
        if (!f) continue;
        const full = path.join(REPORTS_DIR, path.basename(f));
        if (fs.existsSync(full)) fs.rmSync(full, { force: true });
      }
    }
    db.prepare(`DELETE FROM schedules WHERE id = 'sch_daily_uno' OR target_id = 'cli_unominda'`).run();
    db.prepare(`DELETE FROM clients WHERE id = 'cli_unominda'`).run();
  } catch {
    // non-fatal
  }
}

export async function seedIfEmpty() {
  removeLegacyDemoUnominda();
  const userCount = db.prepare('SELECT COUNT(*) AS cnt FROM users').get().cnt;
  if (userCount > 0) return;

  const now = new Date().toISOString();

  // 1. Seed default Admin account only (additional users & roles managed inside Admin Portal)
  const adminName = String(process.env.INITIAL_ADMIN_NAME || 'Admin').trim();
  const adminEmail = String(process.env.INITIAL_ADMIN_EMAIL || 'admin@prowlerhub.local').trim().toLowerCase();
  const adminPassword = process.env.INITIAL_ADMIN_PASSWORD || 'Admin@12345';
  if (!process.env.INITIAL_ADMIN_PASSWORD && process.env.NODE_ENV === 'production') {
    console.warn('[SECURITY WARNING] Seeding default admin password because INITIAL_ADMIN_PASSWORD is not set. Change it immediately after first login.');
  }
  const insertUser = db.prepare(
    `INSERT INTO users (id, name, email, password_hash, role, assigned_client_ids, is_active, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 1, ?)`
  );
  insertUser.run('usr_admin', adminName, adminEmail, hashPassword(adminPassword), 'ADMIN', '[]', now);

  // 2. Notification settings
  getNotificationSettings();

  // 3. Seed Clients (Multi-account & Single-account toggle showcase)
  const insertClient = db.prepare(
    `INSERT INTO clients (id, name, description, account_mode, contact_email, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );
  insertClient.run('cli_apex', 'Apex FinTech', 'Regulated payments & core banking AWS estate', 'MULTI', 'security@apexfintech-demo.local', now, now);
  insertClient.run('cli_vertex', 'Vertex Retail', 'Single-account e-commerce storefront', 'SINGLE', 'cloud@vertexretail-demo.local', now, now);

  // 4. Seed Centralized IAM User Profile (credentials encrypted at rest with AES-256-GCM)
  const centralKey = 'AKIAEXAMPLECENTRAL01';
  db.prepare(
    `INSERT INTO centralized_profiles (id, name, description, hub_account_id, iam_username, access_key_id_enc, secret_access_key_enc, default_role_name, default_external_id, access_key_preview, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    'prof_central_hub',
    'Central Security Audit Hub',
    'Shared centralized IAM user used to assume read-only audit roles across client accounts',
    '307946639115',
    'prowler-central-scanner',
    encryptSecret(centralKey),
    encryptSecret('DEMO_CENTRAL_SECRET_PLACEHOLDER_REPLACE_IN_ADMIN'),
    'ProwlerReadOnlyAuditRole',
    'prowler-hub-ext-2026',
    maskSecret(centralKey, 4, 4),
    now,
    now
  );

  // 5. Seed AWS Accounts across all 3 Auth Methods
  const insertAccount = db.prepare(
    `INSERT INTO aws_accounts (
      id, client_id, account_id, account_name, auth_method,
      iam_username, access_key_id_enc, secret_access_key_enc, access_key_preview,
      centralized_profile_id, role_arn, external_id, role_session_name,
      regions, environment, is_active, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
  );

  const accounts = [
    {
      id: 'acc_apex_prod',
      client_id: 'cli_apex',
      account_id: '112233445566',
      account_name: 'Apex-Payments-Prod',
      auth_method: 'IAM_USER',
      iam_username: 'prowler-apex-audit',
      access_key_id: 'AKIAEXAMPLEAPEXPAY02',
      regions: ['us-east-1', 'us-west-2', 'eu-west-1'],
      environment: 'Production',
    },
    {
      id: 'acc_apex_stage',
      client_id: 'cli_apex',
      account_id: '223344556677',
      account_name: 'Apex-Staging-Sandbox',
      auth_method: 'IAM_ROLE',
      role_arn: 'arn:aws:iam::223344556677:role/SecurityAuditRole',
      external_id: 'apex-ext-audit-id',
      regions: ['us-east-1'],
      environment: 'Staging',
    },
    {
      id: 'acc_vertex_prod',
      client_id: 'cli_vertex',
      account_id: '998877665544',
      account_name: 'Vertex-Ecommerce-Main',
      auth_method: 'IAM_USER',
      iam_username: 'prowler-vertex-ro',
      access_key_id: 'AKIAEXAMPLEVERTEX003',
      regions: ['ap-south-1', 'ap-southeast-1'],
      environment: 'Production',
    },
  ];

  for (const a of accounts) {
    insertAccount.run(
      a.id,
      a.client_id,
      a.account_id,
      a.account_name,
      a.auth_method,
      a.iam_username || '',
      a.access_key_id ? encryptSecret(a.access_key_id) : '',
      a.access_key_id ? encryptSecret('DEMO_SECRET_PLACEHOLDER_REPLACE_IN_ADMIN') : '',
      a.access_key_id ? maskSecret(a.access_key_id, 4, 4) : '',
      a.centralized_profile_id || null,
      a.role_arn || '',
      a.external_id || '',
      'ProwlerAuditSession',
      JSON.stringify(a.regions),
      a.environment,
      now,
      now
    );
  }

  // 6. Seed Schedules
  const insertSched = db.prepare(
    `INSERT INTO schedules (id, name, description, scope_type, target_id, frequency, cron_expression, regions_override, is_enabled, send_ack_email, last_run_at, next_run_at, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, '[]', ?, 1, ?, ?, 'admin@prowlerhub.local', ?, ?)`
  );
  insertSched.run(
    'sch_weekly_all',
    'Weekly All-Clients Posture Audit',
    'Scans every client AWS account every Monday at 02:00 UTC and emails acknowledgement to Admin',
    'ALL_CLIENTS',
    '',
    'WEEKLY',
    '0 2 * * 1',
    1,
    now,
    getNextRunPreview('0 2 * * 1'),
    now,
    now
  );

  // 7. Seed Initial Completed Baseline Batch with real generated XLSX + HTML + Consolidated Client HTML
  const batchId = 'batch_baseline_001';
  db.prepare(
    `INSERT INTO scan_batches (id, name, trigger_type, triggered_by, target_scope, total_accounts, completed_accounts, failed_accounts, status, started_at, completed_at)
     VALUES (?, 'Initial Baseline Assessment (Demo Dataset)', 'MANUAL', 'admin@prowlerhub.local', 'ALL_CLIENTS', ?, 0, 0, 'RUNNING', ?, ?)`
  ).run(batchId, accounts.length, now, now);

  const completedScans = [];
  for (const a of accounts) {
    const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(a.client_id);
    const accRow = db.prepare('SELECT * FROM aws_accounts WHERE id = ?').get(a.id);
    const findings = generateDemoFindings({
      accountId: a.account_id,
      regions: a.regions,
      seedSuffix: 'baseline-v1',
    });
    const scan = await saveScanAndGenerateReports({
      batchId,
      account: accRow,
      client,
      regions: a.regions,
      mode: 'DEMO',
      findings,
      triggeredBy: 'admin@prowlerhub.local',
      liveInventory: false,
      startedAt: now,
    });
    completedScans.push(scan);
  }

  for (const cid of ['cli_apex', 'cli_vertex']) {
    regenerateClientConsolidatedReport(cid);
  }

  db.prepare(
    `UPDATE scan_batches SET completed_accounts = ?, status = 'COMPLETED', completed_at = ? WHERE id = ?`
  ).run(completedScans.length, now, batchId);

  const batch = db.prepare('SELECT * FROM scan_batches WHERE id = ?').get(batchId);
  const mail = await sendBatchAcknowledgementEmail(batch, completedScans);
  db.prepare(`UPDATE scan_batches SET ack_email_sent = 1, ack_email_status = ? WHERE id = ?`).run(mail.status, batchId);
}
