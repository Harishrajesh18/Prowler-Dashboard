import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { db, parseJsonSafe, logAudit } from '../db.js';
import { decryptSecret, safeId } from '../config.js';
import { generateXlsxReport } from '../reports/xlsxGenerator.js';
import { generateSingleAccountHtml, generateMultiAccountHtml, buildAccountReportData } from '../reports/htmlGenerator.js';
import { parseProwlerCsv } from '../reports/csvParser.js';
import { generateDemoFindings } from './demoFindings.js';
import { sendBatchAcknowledgementEmail, getNotificationSettings } from './mailer.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const MODULE_ROOT = path.resolve(__dirname, '..', '..');

let cachedProwlerInfo = null;
let pendingProwlerCheck = null;

function getCandidateProwlerBins() {
  const list = [];
  if (process.env.PROWLER_BIN) list.push(process.env.PROWLER_BIN);
  // Dedicated project virtualenv (Windows & POSIX)
  list.push(path.join(MODULE_ROOT, '.venv-prowler', 'Scripts', 'prowler.exe'));
  list.push(path.join(MODULE_ROOT, '.venv-prowler', 'bin', 'prowler'));
  // Global PATH fallback
  list.push('prowler');
  return list;
}

export async function getProwlerStatus(forceRefresh = false) {
  if (!forceRefresh && cachedProwlerInfo && cachedProwlerInfo.installed) {
    return cachedProwlerInfo;
  }
  if (pendingProwlerCheck) return pendingProwlerCheck;
  pendingProwlerCheck = (async () => {
    try {
      for (const bin of getCandidateProwlerBins()) {
        try {
          if (bin.includes(path.sep) && !fs.existsSync(bin)) continue;
          const { stdout, stderr } = await execFileAsync(bin, ['--version'], { timeout: 90000 });
          const raw = `${stdout || ''}${stderr || ''}`.trim();
          const versionLine = raw.split(/\r?\n/).find((l) => l.trim()) || 'Detected';
          cachedProwlerInfo = { installed: true, bin, version: versionLine.trim() };
          return cachedProwlerInfo;
        } catch {
          // try next candidate
        }
      }
      cachedProwlerInfo = { installed: false, bin: null, version: null };
      return cachedProwlerInfo;
    } finally {
      pendingProwlerCheck = null;
    }
  })();
  return pendingProwlerCheck;
}

export async function isProwlerInstalled() {
  const status = await getProwlerStatus();
  return status.installed;
}

/**
 * Resolves AWS execution credentials for an account based on its auth_method:
 * - IAM_USER: Uses stored separate IAM user access keys.
 * - CENTRALIZED_IAM_USER: Uses linked centralized IAM user credentials (+ target role_arn/external_id for cross-account STS assume).
 * - IAM_ROLE: Uses role_arn + external_id (future-ready cross-account AssumeRole / host role execution).
 */
export function resolveAwsEnv(account) {
  const env = { ...process.env };
  const method = account.auth_method;

  if (method === 'IAM_USER') {
    const accessKey = decryptSecret(account.access_key_id_enc);
    const secretKey = decryptSecret(account.secret_access_key_enc);
    if (accessKey && secretKey) {
      env.AWS_ACCESS_KEY_ID = accessKey;
      env.AWS_SECRET_ACCESS_KEY = secretKey;
    }
    return { env, roleArn: null, externalId: null };
  }

  if (method === 'CENTRALIZED_IAM_USER') {
    const profile = account.centralized_profile_id
      ? db.prepare('SELECT * FROM centralized_profiles WHERE id = ?').get(account.centralized_profile_id)
      : null;
    if (profile) {
      env.AWS_ACCESS_KEY_ID = decryptSecret(profile.access_key_id_enc);
      env.AWS_SECRET_ACCESS_KEY = decryptSecret(profile.secret_access_key_enc);
    }
    const roleArn =
      account.role_arn ||
      (profile?.default_role_name ? `arn:aws:iam::${account.account_id}:role/${profile.default_role_name}` : null);
    const externalId = account.external_id || profile?.default_external_id || null;
    return { env, roleArn, externalId };
  }

  if (method === 'IAM_ROLE') {
    return {
      env,
      roleArn: account.role_arn || null,
      externalId: account.external_id || null,
    };
  }

  return { env, roleArn: null, externalId: null };
}

async function runLiveProwlerCli(account, regions) {
  const prowlerStatus = await getProwlerStatus();
  if (!prowlerStatus.installed || !prowlerStatus.bin) {
    throw new Error('Prowler CLI is not installed on this host.');
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prowler-hub-'));
  try {
    const { env, roleArn, externalId } = resolveAwsEnv(account);
    const args = ['aws', '-M', 'csv', '-o', tmpDir, '--no-banner'];
    if (regions && regions.length > 0) {
      args.push('-f', ...regions);
    }
    if (roleArn) {
      args.push('-R', roleArn);
      if (externalId) args.push('--external-id', externalId);
      if (account.role_session_name) args.push('--role-session-name', account.role_session_name);
    }
    await execFileAsync(prowlerStatus.bin, args, { env, timeout: 1000 * 60 * 30, maxBuffer: 50 * 1024 * 1024 });
    const files = fs.readdirSync(tmpDir).filter((f) => f.endsWith('.csv'));
    if (files.length === 0) {
      throw new Error('Prowler finished without generating a CSV output file.');
    }
    const csvBuf = fs.readFileSync(path.join(tmpDir, files[0]));
    const parsed = parseProwlerCsv(csvBuf);
    return parsed.findings;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Persists a scan, its findings, generates XLSX + Single-Account HTML,
 * and updates the account's latest scan summary.
 */
export async function saveScanAndGenerateReports({
  batchId = null,
  account,
  client,
  regions,
  mode,
  findings,
  triggeredBy = 'system',
  liveInventory = false,
  startedAt = new Date().toISOString(),
}) {
  const scanId = safeId('scan');
  const completedAt = new Date().toISOString();
  const reportData = buildAccountReportData(findings);

  const xlsxResult = await generateXlsxReport({
    scanId,
    accountId: account.account_id,
    accountName: account.account_name,
    clientName: client.name,
    findings,
  });

  const htmlResult = generateSingleAccountHtml({
    scanId,
    clientName: client.name,
    accountId: account.account_id,
    accountName: account.account_name,
    regions,
    mode,
    liveInventory,
    findings,
    generatedAt: completedAt,
  });

  db.prepare(
    `INSERT INTO scans (
      id, batch_id, client_id, account_db_id, account_id, account_name, auth_method, regions,
      mode, status, security_score, total_resources, clear_resources, total_findings,
      critical_count, high_count, medium_count, low_count, network_exposure_count,
      services_count, live_inventory, xlsx_path, html_path, triggered_by, started_at, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    scanId,
    batchId,
    client.id,
    account.id,
    account.account_id,
    account.account_name,
    account.auth_method,
    JSON.stringify(regions),
    mode,
    reportData.grade,
    reportData.R,
    reportData.clear,
    reportData.F,
    reportData.C,
    reportData.H,
    reportData.M,
    reportData.L,
    reportData.sg,
    reportData.nsvc,
    liveInventory ? 1 : 0,
    xlsxResult.fileName,
    htmlResult.fileName,
    triggeredBy,
    startedAt,
    completedAt
  );

  const insertFinding = db.prepare(
    `INSERT INTO findings (
      scan_id, service_name, check_title, severity, status, resource_uid,
      resource_name, region, risk, remediation_text, cost_impact, infra_impact
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  for (const f of findings) {
    insertFinding.run(
      scanId,
      f.service_name,
      f.check_title,
      String(f.severity || 'LOW').toUpperCase(),
      f.status || 'FAIL',
      f.resource_uid || '',
      f.resource_name || '',
      f.region || 'global',
      f.risk || '',
      f.remediation_text || '',
      f.cost_impact || '',
      f.infra_impact || ''
    );
  }

  db.prepare(
    `UPDATE aws_accounts SET last_scan_id = ?, last_scan_at = ?, last_scan_status = 'COMPLETED', updated_at = ? WHERE id = ?`
  ).run(scanId, completedAt, completedAt, account.id);

  return db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId);
}

/**
 * Regenerates the Consolidated Multi-Account HTML Report for a client using each account's latest completed scan.
 */
export function regenerateClientConsolidatedReport(clientId) {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(clientId);
  if (!client) return null;

  const accounts = db
    .prepare('SELECT * FROM aws_accounts WHERE client_id = ? AND is_active = 1 ORDER BY account_name ASC')
    .all(clientId);

  const accountsWithScans = [];
  for (const acc of accounts) {
    const latestScan = acc.last_scan_id
      ? db.prepare('SELECT * FROM scans WHERE id = ?').get(acc.last_scan_id)
      : db
          .prepare(`SELECT * FROM scans WHERE account_db_id = ? AND status = 'COMPLETED' ORDER BY completed_at DESC LIMIT 1`)
          .get(acc.id);
    if (!latestScan) continue;

    const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ?').all(latestScan.id);
    accountsWithScans.push({
      accountId: acc.account_id,
      accountName: acc.account_name,
      authMethod: acc.auth_method,
      liveInventory: Boolean(latestScan.live_inventory),
      findings,
    });
  }

  const now = new Date().toISOString();
  const res = generateMultiAccountHtml({
    clientId: client.id,
    clientName: client.name,
    accountsWithScans,
    generatedAt: now,
  });

  db.prepare(
    `UPDATE clients SET consolidated_html_path = ?, consolidated_generated_at = ?, updated_at = ? WHERE id = ?`
  ).run(res.fileName, now, now, client.id);

  return res;
}

/**
 * Executes a scan batch over a list of account records, builds all XLSX + HTML + Consolidated reports,
 * and sends an Admin Acknowledgement Email if enabled.
 */
export async function executeScanBatch({
  name,
  triggerType = 'MANUAL',
  scheduleId = null,
  triggeredBy = 'system',
  targetScope = 'CUSTOM',
  accountIds = [],
  regionsOverride = null,
  preferMode = 'AUTO', // 'LIVE' | 'DEMO' | 'AUTO'
  sendAckEmail = true,
}) {
  const accounts = accountIds
    .map((id) => db.prepare('SELECT * FROM aws_accounts WHERE id = ? AND is_active = 1').get(id))
    .filter(Boolean);

  if (accounts.length === 0) {
    throw new Error('No active AWS accounts matched the scan target.');
  }

  const batchId = safeId('batch');
  const startedAt = new Date().toISOString();
  db.prepare(
    `INSERT INTO scan_batches (id, name, trigger_type, schedule_id, triggered_by, target_scope, total_accounts, completed_accounts, failed_accounts, status, started_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, 'RUNNING', ?)`
  ).run(batchId, name, triggerType, scheduleId, triggeredBy, targetScope, accounts.length, startedAt);

  const prowlerReady = preferMode !== 'DEMO' ? await isProwlerInstalled() : false;
  const completedScans = [];
  const touchedClients = new Set();
  let failedCount = 0;

  for (const acc of accounts) {
    const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(acc.client_id);
    if (!client) continue;
    const accRegions =
      regionsOverride && regionsOverride.length > 0
        ? regionsOverride
        : parseJsonSafe(acc.regions, ['ap-south-1']);
    const scanStart = new Date().toISOString();

    try {
      let findings;
      let actualMode = 'DEMO';
      let liveInv = false;

      if (preferMode === 'LIVE' || (preferMode === 'AUTO' && prowlerReady)) {
        if (!prowlerReady) {
          throw new Error('Prowler CLI is not installed on this host. Switch mode to Demo or import a Prowler CSV.');
        }
        findings = await runLiveProwlerCli(acc, accRegions);
        actualMode = 'LIVE';
        liveInv = true;
      } else {
        findings = generateDemoFindings({
          accountId: acc.account_id,
          regions: accRegions,
          seedSuffix: `${batchId}-${Date.now()}`,
        });
        actualMode = 'DEMO';
        liveInv = false;
      }

      const scan = await saveScanAndGenerateReports({
        batchId,
        account: acc,
        client,
        regions: accRegions,
        mode: actualMode,
        findings,
        triggeredBy,
        liveInventory: liveInv,
        startedAt: scanStart,
      });

      completedScans.push(scan);
      touchedClients.add(client.id);
    } catch (err) {
      failedCount++;
      const failScanId = safeId('scan');
      db.prepare(
        `INSERT INTO scans (id, batch_id, client_id, account_db_id, account_id, account_name, auth_method, regions, mode, status, error_message, triggered_by, started_at, completed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'FAILED', ?, ?, ?, ?)`
      ).run(
        failScanId,
        batchId,
        client.id,
        acc.id,
        acc.account_id,
        acc.account_name,
        acc.auth_method,
        JSON.stringify(accRegions),
        preferMode === 'LIVE' ? 'LIVE' : 'DEMO',
        err.message,
        triggeredBy,
        scanStart,
        new Date().toISOString()
      );
      db.prepare(`UPDATE aws_accounts SET last_scan_status = 'FAILED', updated_at = ? WHERE id = ?`).run(
        new Date().toISOString(),
        acc.id
      );
    }
  }

  // Regenerate Consolidated Multi-Account HTML report for every touched client
  for (const cid of touchedClients) {
    regenerateClientConsolidatedReport(cid);
  }

  const completedAt = new Date().toISOString();
  const batchStatus = failedCount === accounts.length ? 'FAILED' : failedCount > 0 ? 'PARTIAL' : 'COMPLETED';
  db.prepare(
    `UPDATE scan_batches SET completed_accounts = ?, failed_accounts = ?, status = ?, completed_at = ? WHERE id = ?`
  ).run(completedScans.length, failedCount, batchStatus, completedAt, batchId);

  const batch = db.prepare('SELECT * FROM scan_batches WHERE id = ?').get(batchId);
  const notif = getNotificationSettings();
  const shouldEmail =
    sendAckEmail &&
    ((triggerType === 'SCHEDULED' && notif.auto_ack_on_schedule_complete) ||
      (triggerType !== 'SCHEDULED' && notif.auto_ack_on_batch_complete));

  if (shouldEmail && completedScans.length > 0) {
    const mailResult = await sendBatchAcknowledgementEmail(batch, completedScans);
    db.prepare(`UPDATE scan_batches SET ack_email_sent = ?, ack_email_status = ? WHERE id = ?`).run(
      mailResult.status === 'SENT' || mailResult.status === 'SIMULATED' ? 1 : 0,
      mailResult.status,
      batchId
    );
    batch.ack_email_sent = mailResult.status === 'SENT' || mailResult.status === 'SIMULATED' ? 1 : 0;
    batch.ack_email_status = mailResult.status;
  }

  logAudit(triggeredBy, 'SCAN_BATCH_COMPLETED', 'scan_batch', batchId, `${name} (${completedScans.length}/${accounts.length} ok)`);
  return { batch, scans: completedScans, prowlerInstalled: prowlerReady };
}
