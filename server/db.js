import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { DB_PATH } from './config.js';

export const db = new DatabaseSync(DB_PATH);

export function initSchema() {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 10000;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('ADMIN','ANALYST','VIEWER')),
      assigned_client_ids TEXT DEFAULT '[]',
      is_active INTEGER NOT NULL DEFAULT 1,
      session_timeout_minutes INTEGER NOT NULL DEFAULT 60,
      token_version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      last_login_at TEXT
    );

    CREATE TABLE IF NOT EXISTS password_reset_tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      token_hash TEXT UNIQUE NOT NULL,
      requested_by TEXT NOT NULL DEFAULT 'self',
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_pwd_reset_user ON password_reset_tokens(user_id);

    CREATE TABLE IF NOT EXISTS clients (
      id TEXT PRIMARY KEY,
      name TEXT UNIQUE NOT NULL,
      description TEXT DEFAULT '',
      account_mode TEXT NOT NULL CHECK(account_mode IN ('SINGLE','MULTI')) DEFAULT 'MULTI',
      contact_email TEXT DEFAULT '',
      consolidated_html_path TEXT,
      consolidated_generated_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS centralized_profiles (
      id TEXT PRIMARY KEY,
      name TEXT UNIQUE NOT NULL,
      description TEXT DEFAULT '',
      hub_account_id TEXT DEFAULT '',
      iam_username TEXT DEFAULT '',
      access_key_id_enc TEXT NOT NULL,
      secret_access_key_enc TEXT NOT NULL,
      default_role_name TEXT DEFAULT 'ProwlerReadOnlyAuditRole',
      default_external_id TEXT DEFAULT '',
      access_key_preview TEXT DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS aws_accounts (
      id TEXT PRIMARY KEY,
      client_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      account_name TEXT NOT NULL,
      auth_method TEXT NOT NULL CHECK(auth_method IN ('IAM_USER','CENTRALIZED_IAM_USER','IAM_ROLE')),
      -- IAM_USER fields
      iam_username TEXT DEFAULT '',
      access_key_id_enc TEXT DEFAULT '',
      secret_access_key_enc TEXT DEFAULT '',
      access_key_preview TEXT DEFAULT '',
      -- CENTRALIZED_IAM_USER fields
      centralized_profile_id TEXT,
      -- IAM_ROLE / cross-account AssumeRole fields (active for CENTRALIZED_IAM_USER and future-ready IAM_ROLE)
      role_arn TEXT DEFAULT '',
      external_id TEXT DEFAULT '',
      role_session_name TEXT DEFAULT 'ProwlerAuditSession',
      -- Scan settings
      regions TEXT NOT NULL DEFAULT '["ap-south-1"]',
      environment TEXT DEFAULT 'Production',
      is_active INTEGER NOT NULL DEFAULT 1,
      last_scan_id TEXT,
      last_scan_at TEXT,
      last_scan_status TEXT DEFAULT 'NEVER',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
      FOREIGN KEY (centralized_profile_id) REFERENCES centralized_profiles(id) ON DELETE SET NULL,
      UNIQUE(client_id, account_id)
    );

    CREATE TABLE IF NOT EXISTS scan_batches (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      trigger_type TEXT NOT NULL CHECK(trigger_type IN ('MANUAL','SCHEDULED','CSV_IMPORT')),
      schedule_id TEXT,
      triggered_by TEXT,
      target_scope TEXT NOT NULL,
      total_accounts INTEGER NOT NULL DEFAULT 0,
      completed_accounts INTEGER NOT NULL DEFAULT 0,
      failed_accounts INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'RUNNING',
      ack_email_sent INTEGER NOT NULL DEFAULT 0,
      ack_email_status TEXT DEFAULT '',
      progress_log TEXT DEFAULT '',
      queue_lane TEXT DEFAULT 'MANUAL',
      client_names TEXT DEFAULT '',
      account_names TEXT DEFAULT '',
      account_ids_json TEXT DEFAULT '[]',
      regions_override_json TEXT DEFAULT '[]',
      prefer_mode TEXT DEFAULT 'AUTO',
      send_ack_email INTEGER DEFAULT 1,
      queue_position INTEGER DEFAULT 0,
      queued_at TEXT,
      processing_started_at TEXT,
      started_at TEXT NOT NULL,
      completed_at TEXT
    );

    CREATE TABLE IF NOT EXISTS processing_settings (
      id INTEGER PRIMARY KEY CHECK(id = 1),
      manual_trigger_mode TEXT NOT NULL CHECK(manual_trigger_mode IN ('QUEUE','PARALLEL')) DEFAULT 'QUEUE',
      scheduled_job_mode TEXT NOT NULL CHECK(scheduled_job_mode IN ('QUEUE','PARALLEL')) DEFAULT 'QUEUE',
      updated_by TEXT DEFAULT '',
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      batch_id TEXT,
      client_id TEXT NOT NULL,
      account_db_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      account_name TEXT NOT NULL,
      auth_method TEXT NOT NULL,
      regions TEXT NOT NULL,
      mode TEXT NOT NULL CHECK(mode IN ('LIVE','DEMO','CSV_IMPORT')) DEFAULT 'DEMO',
      status TEXT NOT NULL CHECK(status IN ('QUEUED','RUNNING','COMPLETED','FAILED')) DEFAULT 'RUNNING',
      security_score INTEGER NOT NULL DEFAULT 0,
      total_resources INTEGER NOT NULL DEFAULT 0,
      clear_resources INTEGER NOT NULL DEFAULT 0,
      total_findings INTEGER NOT NULL DEFAULT 0,
      critical_count INTEGER NOT NULL DEFAULT 0,
      high_count INTEGER NOT NULL DEFAULT 0,
      medium_count INTEGER NOT NULL DEFAULT 0,
      low_count INTEGER NOT NULL DEFAULT 0,
      network_exposure_count INTEGER NOT NULL DEFAULT 0,
      services_count INTEGER NOT NULL DEFAULT 0,
      live_inventory INTEGER NOT NULL DEFAULT 0,
      ec2_inventory_json TEXT DEFAULT '',
      xlsx_path TEXT,
      html_path TEXT,
      error_message TEXT,
      triggered_by TEXT,
      started_at TEXT NOT NULL,
      completed_at TEXT,
      FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
      FOREIGN KEY (account_db_id) REFERENCES aws_accounts(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS findings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id TEXT NOT NULL,
      service_name TEXT NOT NULL,
      check_title TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'FAIL',
      resource_uid TEXT DEFAULT '',
      resource_name TEXT DEFAULT '',
      region TEXT DEFAULT '',
      risk TEXT DEFAULT '',
      remediation_text TEXT DEFAULT '',
      cost_impact TEXT DEFAULT '',
      infra_impact TEXT DEFAULT '',
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
    CREATE INDEX IF NOT EXISTS idx_scans_client_id ON scans(client_id);
    CREATE INDEX IF NOT EXISTS idx_scans_account_db_id ON scans(account_db_id);

    CREATE TABLE IF NOT EXISTS schedules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT DEFAULT '',
      scope_type TEXT NOT NULL CHECK(scope_type IN ('ALL_CLIENTS','CLIENT','ACCOUNT')),
      target_id TEXT DEFAULT '',
      frequency TEXT NOT NULL CHECK(frequency IN ('DAILY','WEEKLY','MONTHLY','CUSTOM_CRON')),
      cron_expression TEXT NOT NULL,
      regions_override TEXT DEFAULT '[]',
      is_enabled INTEGER NOT NULL DEFAULT 1,
      send_ack_email INTEGER NOT NULL DEFAULT 1,
      last_run_at TEXT,
      next_run_at TEXT,
      created_by TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS notification_settings (
      id INTEGER PRIMARY KEY CHECK(id = 1),
      admin_emails TEXT NOT NULL DEFAULT 'admin@prowlerhub.local',
      auto_ack_on_batch_complete INTEGER NOT NULL DEFAULT 1,
      auto_ack_on_schedule_complete INTEGER NOT NULL DEFAULT 1,
      smtp_enabled INTEGER NOT NULL DEFAULT 0,
      smtp_host TEXT DEFAULT '',
      smtp_port INTEGER DEFAULT 587,
      smtp_secure INTEGER DEFAULT 0,
      smtp_user TEXT DEFAULT '',
      smtp_pass_enc TEXT DEFAULT '',
      from_address TEXT DEFAULT 'prowler-alerts@prowlerhub.local',
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS email_logs (
      id TEXT PRIMARY KEY,
      batch_id TEXT,
      recipients TEXT NOT NULL,
      subject TEXT NOT NULL,
      delivery_mode TEXT NOT NULL,
      status TEXT NOT NULL,
      details TEXT DEFAULT '',
      body_preview TEXT DEFAULT '',
      sent_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_email TEXT DEFAULT 'system',
      action TEXT NOT NULL,
      entity_type TEXT DEFAULT '',
      entity_id TEXT DEFAULT '',
      details TEXT DEFAULT '',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS finding_remediation (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      client_id TEXT NOT NULL,
      account_db_id TEXT NOT NULL,
      finding_key TEXT NOT NULL,
      service_name TEXT NOT NULL,
      check_title TEXT NOT NULL,
      severity TEXT NOT NULL,
      resource_uid TEXT DEFAULT '',
      resource_name TEXT DEFAULT '',
      region TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN','IN_PROGRESS','FIXED_PENDING_VERIFICATION','VERIFIED_FIXED','STILL_FAILING','CLOSED')),
      analyst_note TEXT DEFAULT '',
      updated_by TEXT DEFAULT '',
      updated_at TEXT NOT NULL,
      last_verified_scan_id TEXT,
      last_verified_at TEXT,
      UNIQUE(account_db_id, finding_key),
      FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
      FOREIGN KEY (account_db_id) REFERENCES aws_accounts(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_remediation_account ON finding_remediation(account_db_id);

    CREATE TABLE IF NOT EXISTS validation_requests (
      id TEXT PRIMARY KEY,
      client_id TEXT NOT NULL,
      account_db_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      account_name TEXT NOT NULL,
      requested_by_user_id TEXT NOT NULL,
      requested_by_email TEXT NOT NULL,
      requested_by_name TEXT NOT NULL,
      analyst_note TEXT DEFAULT '',
      finding_keys TEXT NOT NULL DEFAULT '[]',
      status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','RUNNING','COMPLETED','REJECTED')),
      rerun_scan_id TEXT,
      verified_fixed_count INTEGER NOT NULL DEFAULT 0,
      still_failing_count INTEGER NOT NULL DEFAULT 0,
      admin_note TEXT DEFAULT '',
      reviewed_by TEXT DEFAULT '',
      validation_results TEXT DEFAULT '[]',
      created_at TEXT NOT NULL,
      completed_at TEXT,
      analyst_acknowledged_at TEXT,
      FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
      FOREIGN KEY (account_db_id) REFERENCES aws_accounts(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      target_role TEXT,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'INFO',
      entity_type TEXT DEFAULT '',
      entity_id TEXT DEFAULT '',
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id);
    CREATE INDEX IF NOT EXISTS idx_notifications_role ON notifications(target_role);
  `);

  // Safe schema migrations for existing SQLite databases
  const batchCols = db.prepare(`PRAGMA table_info(scan_batches)`).all().map((c) => c.name);
  const batchMigrations = [
    ['progress_log', `TEXT DEFAULT ''`],
    ['queue_lane', `TEXT DEFAULT 'MANUAL'`],
    ['client_names', `TEXT DEFAULT ''`],
    ['account_names', `TEXT DEFAULT ''`],
    ['account_ids_json', `TEXT DEFAULT '[]'`],
    ['regions_override_json', `TEXT DEFAULT '[]'`],
    ['prefer_mode', `TEXT DEFAULT 'AUTO'`],
    ['send_ack_email', `INTEGER DEFAULT 1`],
    ['queue_position', `INTEGER DEFAULT 0`],
    ['queued_at', `TEXT`],
    ['processing_started_at', `TEXT`],
  ];
  for (const [col, def] of batchMigrations) {
    if (!batchCols.includes(col)) {
      db.exec(`ALTER TABLE scan_batches ADD COLUMN ${col} ${def}`);
    }
  }
  const scanCols = db.prepare(`PRAGMA table_info(scans)`).all().map((c) => c.name);
  if (!scanCols.includes('ec2_inventory_json')) {
    db.exec(`ALTER TABLE scans ADD COLUMN ec2_inventory_json TEXT DEFAULT ''`);
  }
  const userCols = db.prepare(`PRAGMA table_info(users)`).all().map((c) => c.name);
  if (!userCols.includes('session_timeout_minutes')) {
    db.exec(`ALTER TABLE users ADD COLUMN session_timeout_minutes INTEGER NOT NULL DEFAULT 60`);
  }
  if (!userCols.includes('token_version')) {
    db.exec(`ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1`);
  }

  // Ensure default processing_settings row exists
  const existingSettings = db.prepare('SELECT id FROM processing_settings WHERE id = 1').get();
  if (!existingSettings) {
    db.prepare(
      `INSERT INTO processing_settings (id, manual_trigger_mode, scheduled_job_mode, updated_by, updated_at)
       VALUES (1, 'QUEUE', 'QUEUE', 'system', ?)`
    ).run(new Date().toISOString());
  }
}

export function getProcessingSettings() {
  const row = db.prepare('SELECT * FROM processing_settings WHERE id = 1').get();
  if (row) return row;
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO processing_settings (id, manual_trigger_mode, scheduled_job_mode, updated_by, updated_at)
     VALUES (1, 'QUEUE', 'QUEUE', 'system', ?)`
  ).run(now);
  return db.prepare('SELECT * FROM processing_settings WHERE id = 1').get();
}

export function cleanupStuckJobs() {
  const now = new Date().toISOString();
  try {
    db.prepare(
      `UPDATE scan_batches SET status = 'FAILED', queue_position = 0, completed_at = ?, progress_log = COALESCE(progress_log, '') || '\n[SYSTEM] Interrupted by server restart.' WHERE status IN ('RUNNING', 'QUEUED')`
    ).run(now);
    db.prepare(
      `UPDATE scans SET status = 'FAILED', completed_at = ?, error_message = COALESCE(error_message, 'Interrupted by server restart') WHERE status IN ('RUNNING', 'QUEUED')`
    ).run(now);
    db.prepare(
      `UPDATE aws_accounts SET last_scan_status = 'FAILED', updated_at = ? WHERE last_scan_status IN ('RUNNING', 'QUEUED')`
    ).run(now);
    db.prepare(
      `UPDATE validation_requests SET status = 'PENDING', admin_note = 'Previous rerun was interrupted by server restart. Please rerun.' WHERE status IN ('RUNNING', 'QUEUED')`
    ).run();
  } catch {
    // non-fatal
  }
}

export function makeFindingKey(f) {
  return [
    String(f.service_name || '').trim().toLowerCase(),
    String(f.check_title || '').trim(),
    String(f.resource_uid || '').trim(),
    String(f.region || 'global').trim().toLowerCase(),
  ].join('::');
}

export function createNotification({ userId = null, targetRole = null, title, message, type = 'INFO', entityType = '', entityId = '' }) {
  try {
    const id = `ntf_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    db.prepare(
      `INSERT INTO notifications (id, user_id, target_role, title, message, type, entity_type, entity_id, is_read, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`
    ).run(id, userId, targetRole, title, message, type, entityType, entityId, new Date().toISOString());
    return id;
  } catch {
    return null;
  }
}

export function logAudit(userEmail, action, entityType = '', entityId = '', details = '') {
  try {
    db.prepare(
      `INSERT INTO audit_logs (user_email, action, entity_type, entity_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?)`
    ).run(userEmail || 'system', action, entityType, entityId, details, new Date().toISOString());
  } catch {
    // non-fatal
  }
}

export function parseJsonSafe(str, fallback) {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}
