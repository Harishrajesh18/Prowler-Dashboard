import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { db, parseJsonSafe, logAudit, getProcessingSettings } from '../db.js';
import { decryptSecret, safeId } from '../config.js';
import { generateXlsxReport } from '../reports/xlsxGenerator.js';
import { generateSingleAccountHtml, generateMultiAccountHtml, buildAccountReportData } from '../reports/htmlGenerator.js';
import { parseProwlerCsv } from '../reports/csvParser.js';
import { generateDemoFindings } from './demoFindings.js';
import { sendBatchAcknowledgementEmail, getNotificationSettings } from './mailer.js';
import { fetchEc2Inventory, safeParseInventory } from './ec2Enricher.js';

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
    const accessKey = decryptSecret(account.access_key_id_enc).trim();
    const secretKey = decryptSecret(account.secret_access_key_enc).trim();
    if (!accessKey || !secretKey) {
      throw new Error(
        `Missing or unreadable IAM User credentials for ${account.account_name} (${account.account_id}). Re-enter the AWS Access Key & Secret Key in Admin Portal (check that .master.key / PROWLER_MASTER_KEY has not changed).`
      );
    }
    delete env.AWS_SESSION_TOKEN;
    delete env.AWS_PROFILE;
    delete env.AWS_DEFAULT_PROFILE;
    delete env.AWS_SHARED_CREDENTIALS_FILE;
    env.AWS_EC2_METADATA_DISABLED = 'true';
    env.AWS_ACCESS_KEY_ID = accessKey;
    env.AWS_SECRET_ACCESS_KEY = secretKey;
    return { env, roleArn: null, externalId: null };
  }

  if (method === 'CENTRALIZED_IAM_USER') {
    const profile = account.centralized_profile_id
      ? db.prepare('SELECT * FROM centralized_profiles WHERE id = ?').get(account.centralized_profile_id)
      : null;
    if (!profile) {
      throw new Error(`Centralized IAM User profile is missing for ${account.account_name} (${account.account_id}).`);
    }
    const accessKey = decryptSecret(profile.access_key_id_enc).trim();
    const secretKey = decryptSecret(profile.secret_access_key_enc).trim();
    if (!accessKey || !secretKey) {
      throw new Error(
        `Missing or unreadable credentials in Centralized Profile "${profile.name}". Re-enter the keys in Admin Portal.`
      );
    }
    delete env.AWS_SESSION_TOKEN;
    delete env.AWS_PROFILE;
    delete env.AWS_DEFAULT_PROFILE;
    delete env.AWS_SHARED_CREDENTIALS_FILE;
    env.AWS_EC2_METADATA_DISABLED = 'true';
    env.AWS_ACCESS_KEY_ID = accessKey;
    env.AWS_SECRET_ACCESS_KEY = secretKey;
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

function stripAnsi(str) {
  return String(str || '').replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '');
}

export function appendBatchLog(batchId, line) {
  try {
    const row = db.prepare('SELECT progress_log FROM scan_batches WHERE id = ?').get(batchId);
    const stamp = new Date().toISOString().slice(11, 19);
    const clean = stripAnsi(line).trim();
    if (!clean) return;
    let next = `${row?.progress_log ? `${row.progress_log}\n` : ''}[${stamp}] ${clean}`;
    if (next.length > 16000) next = next.slice(next.length - 16000);
    db.prepare('UPDATE scan_batches SET progress_log = ? WHERE id = ?').run(next, batchId);
  } catch {
    // non-fatal
  }
}

function findCsvFilesRecursive(dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...findCsvFilesRecursive(full));
    } else if (entry.name.toLowerCase().endsWith('.csv')) {
      results.push(full);
    }
  }
  return results;
}

async function runLiveProwlerCli(account, regions, batchId = null) {
  const prowlerStatus = await getProwlerStatus();
  if (!prowlerStatus.installed || !prowlerStatus.bin) {
    throw new Error('Prowler CLI is not installed on this host.');
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prowler-hub-'));
  try {
    const { env, roleArn, externalId } = resolveAwsEnv(account);
    env.PYTHONUNBUFFERED = '1';
    env.NO_COLOR = '1';
    env.AWS_DEFAULT_REGION = (regions && regions[0]) || env.AWS_DEFAULT_REGION || 'us-east-1';
    env.AWS_REGION = env.AWS_DEFAULT_REGION;

    const args = ['aws', '-M', 'csv', '-o', tmpDir, '--no-banner', '--no-color', '--ignore-exit-code-3', '--log-level', 'ERROR'];
    if (regions && regions.length > 0) {
      args.push('-f', ...regions);
    }
    if (roleArn) {
      args.push('-R', roleArn);
      if (externalId) args.push('--external-id', externalId);
      if (account.role_session_name) args.push('--role-session-name', account.role_session_name);
    }

    if (batchId) {
      appendBatchLog(batchId, `Launching Prowler (${prowlerStatus.version || 'CLI'}) for ${account.account_name} (${account.account_id}) in regions: ${(regions || []).join(', ')}`);
      appendBatchLog(batchId, `Auth method: ${account.auth_method}${roleArn ? ` (Role: ${roleArn})` : ''} | Key: ${env.AWS_ACCESS_KEY_ID ? `${env.AWS_ACCESS_KEY_ID.slice(0, 4)}...${env.AWS_ACCESS_KEY_ID.slice(-4)}` : 'default chain'}`);
    }

    const tailLines = [];
    const createLineHandler = (streamName) => {
      let leftover = '';
      const pushLine = (rawLine) => {
        const line = stripAnsi(rawLine).trim();
        if (!line) return;
        tailLines.push(line);
        if (tailLines.length > 40) tailLines.shift();
        const isImportant =
          streamName === 'stderr' ||
          line.includes('->') ||
          /ERROR|CRITICAL|WARNING|Exception|Traceback|Scanning|Completed|InvalidClientTokenId|AccessDenied|NoCredentials|ExpiredToken|AuthFailure|UnrecognizedClient|SignatureDoesNotMatch|Could not connect|timed out|ValidationError|EndpointConnectionError/i.test(line);
        if (batchId && isImportant) {
          appendBatchLog(batchId, `[${streamName}] ${line.slice(0, 400)}`);
        }
      };
      return {
        onData: (chunk) => {
          leftover += chunk.toString('utf8');
          const parts = leftover.split(/\r?\n/);
          leftover = parts.pop() || '';
          for (const part of parts) pushLine(part);
        },
        flush: () => {
          if (leftover) pushLine(leftover);
          leftover = '';
        },
      };
    };

    const stdoutHandler = createLineHandler('stdout');
    const stderrHandler = createLineHandler('stderr');

    const exitCode = await new Promise((resolve, reject) => {
      const child = spawn(prowlerStatus.bin, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
      const timer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch {}
        reject(new Error('Prowler scan timed out after 30 minutes.'));
      }, 1000 * 60 * 30);

      child.stdout.on('data', stdoutHandler.onData);
      child.stderr.on('data', stderrHandler.onData);
      child.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      child.on('close', (code) => {
        clearTimeout(timer);
        stdoutHandler.flush();
        stderrHandler.flush();
        resolve(code ?? 0);
      });
    });

    const allCsvFiles = findCsvFilesRecursive(tmpDir);
    // Prowler 5.x auto-generates dozens of compliance CSVs inside <outputDir>/compliance/ during default scans.
    // ONLY take the main root findings CSV (<outputDir>/prowler-output-<accountId>-<timestamp>.csv), NEVER compliance CSVs.
    const rootCsvFiles = fs
      .readdirSync(tmpDir, { withFileTypes: true })
      .filter((entry) => entry.isFile() && entry.name.toLowerCase().endsWith('.csv'))
      .map((entry) => path.join(tmpDir, entry.name));

    const mainOutputCsvs = rootCsvFiles.filter((filePath) =>
      /^prowler-output-.*\.csv$/i.test(path.basename(filePath))
    );
    const candidateCsvs = mainOutputCsvs.length > 0 ? mainOutputCsvs : rootCsvFiles;

    if (candidateCsvs.length === 0) {
      const errTail = tailLines.slice(-10).join(' | ') || `exit code ${exitCode}`;
      const complianceCount = allCsvFiles.length;
      const extra = complianceCount > 0 ? ` (found ${complianceCount} compliance CSV(s) only, missing main prowler-output-*.csv)` : '';
      throw new Error(`Prowler exited with code ${exitCode} without generating main prowler-output-*.csv report${extra}: ${errTail}`);
    }

    if (exitCode !== 0 && exitCode !== 3 && batchId) {
      appendBatchLog(batchId, `Warning: Prowler exited with code ${exitCode}, but main CSV report was generated and will be parsed.`);
    }

    candidateCsvs.sort((a, b) => fs.statSync(b).size - fs.statSync(a).size);
    const selectedCsv = candidateCsvs[0];
    const selectedSizeKb = (fs.statSync(selectedCsv).size / 1024).toFixed(1);
    const skippedCompliance = allCsvFiles.length - rootCsvFiles.length;
    if (batchId) {
      appendBatchLog(
        batchId,
        `Using main CSV: ${path.basename(selectedCsv)} (${selectedSizeKb} KB)${skippedCompliance > 0 ? ` — ignored ${skippedCompliance} compliance CSV(s)` : ''}.`
      );
    }

    const csvBuf = fs.readFileSync(selectedCsv);
    const parsed = parseProwlerCsv(csvBuf);
    if (batchId) {
      appendBatchLog(batchId, `Parsed ${parsed.findings.length} FAIL finding(s) (${parsed.passedCount} PASS ignored) for ${account.account_name}.`);
    }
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
  ec2Inventory = null,
  startedAt = new Date().toISOString(),
}) {
  const scanId = safeId('scan');
  const completedAt = new Date().toISOString();
  const reportData = buildAccountReportData(findings, ec2Inventory);

  const xlsxResult = await generateXlsxReport({
    scanId,
    accountId: account.account_id,
    accountName: account.account_name,
    clientName: client.name,
    findings,
    ec2Inventory,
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
    ec2Inventory,
    generatedAt: completedAt,
  });

  db.exec('BEGIN');
  try {
    db.prepare(
      `INSERT INTO scans (
        id, batch_id, client_id, account_db_id, account_id, account_name, auth_method, regions,
        mode, status, security_score, total_resources, clear_resources, total_findings,
        critical_count, high_count, medium_count, low_count, network_exposure_count,
        services_count, live_inventory, ec2_inventory_json, xlsx_path, html_path, triggered_by, started_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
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
      ec2Inventory ? JSON.stringify(ec2Inventory) : '',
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
        String(f.status || 'FAIL').toUpperCase().trim(),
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
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId);
}

/**
 * Regenerates the client-level HTML report using each active account's latest completed scan:
 * - SINGLE account mode -> Single-Account HTML format (no multi-account wrapper/dropdown)
 * - MULTI account mode  -> Consolidated Multi-Account HTML format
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
      regions: parseJsonSafe(latestScan.regions, parseJsonSafe(acc.regions, ['ap-south-1'])),
      mode: latestScan.mode || 'LIVE',
      scanId: latestScan.id,
      liveInventory: Boolean(latestScan.live_inventory),
      ec2Inventory: safeParseInventory(latestScan.ec2_inventory_json),
      findings,
    });
  }

  const now = new Date().toISOString();
  if (accountsWithScans.length === 0) {
    db.prepare(
      `UPDATE clients SET consolidated_html_path = NULL, consolidated_generated_at = NULL, updated_at = ? WHERE id = ?`
    ).run(now, client.id);
    return null;
  }

  let res;
  if (client.account_mode === 'SINGLE') {
    const entry = accountsWithScans[0];
    const safeClient = String(client.name || 'client').replace(/[^a-z0-9_-]/gi, '_');
    const safeAcc = String(entry.accountName || entry.accountId || 'account').replace(/[^a-z0-9_-]/gi, '_');
    res = generateSingleAccountHtml({
      scanId: entry.scanId,
      clientName: client.name,
      accountId: entry.accountId,
      accountName: entry.accountName,
      regions: entry.regions,
      mode: entry.mode,
      liveInventory: entry.liveInventory,
      findings: entry.findings,
      ec2Inventory: entry.ec2Inventory,
      generatedAt: now,
      outputFileName: `${safeClient}_${safeAcc}_${entry.accountId}_Single-Account_Report_${client.id}.html`,
    });
  } else {
    res = generateMultiAccountHtml({
      clientId: client.id,
      clientName: client.name,
      accountsWithScans,
      generatedAt: now,
    });
  }

  db.prepare(
    `UPDATE clients SET consolidated_html_path = ?, consolidated_generated_at = ?, updated_at = ? WHERE id = ?`
  ).run(res.fileName, now, now, client.id);

  return res;
}

async function runBatchWorker({
  batchId,
  name,
  triggerType,
  triggeredBy,
  accounts,
  regionsOverride,
  preferMode,
  sendAckEmail,
  onComplete,
}) {
  const prowlerReady = preferMode !== 'DEMO' ? await isProwlerInstalled() : false;
  appendBatchLog(batchId, `Started batch "${name}" across ${accounts.length} account(s) [mode=${preferMode}, prowlerReady=${prowlerReady}].`);

  const completedScans = [];
  const touchedClients = new Set();
  let failedCount = 0;
  let lastError = '';

  for (const acc of accounts) {
    const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(acc.client_id);
    if (!client) continue;
    const accRegions =
      regionsOverride && regionsOverride.length > 0
        ? regionsOverride
        : parseJsonSafe(acc.regions, ['ap-south-1']);
    const scanStart = new Date().toISOString();

    db.prepare(`UPDATE aws_accounts SET last_scan_status = 'RUNNING', updated_at = ? WHERE id = ?`).run(
      scanStart,
      acc.id
    );

    try {
      let findings;
      let actualMode = 'DEMO';
      let liveInv = false;

      let ec2Inventory = null;
      if (preferMode === 'LIVE' || (preferMode === 'AUTO' && prowlerReady)) {
        if (!prowlerReady) {
          throw new Error('Prowler CLI is not installed on this host. Switch mode to Demo or import a Prowler CSV.');
        }
        findings = await runLiveProwlerCli(acc, accRegions, batchId);
        actualMode = 'LIVE';
        liveInv = true;
        // Post-scan read-only EC2 enrichment (never fails or stops report generation)
        ec2Inventory = await fetchEc2Inventory(acc, accRegions, findings, batchId);
      } else {
        appendBatchLog(batchId, `Running Demo simulation for ${acc.account_name} (${acc.account_id})...`);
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
        ec2Inventory,
        startedAt: scanStart,
      });

      completedScans.push(scan);
      touchedClients.add(client.id);
      appendBatchLog(batchId, `Completed ${acc.account_name} (${acc.account_id}) — ${scan.critical_count} Critical, ${scan.high_count} High, Score ${scan.security_score}%.`);
      db.prepare(`UPDATE scan_batches SET completed_accounts = ?, failed_accounts = ? WHERE id = ?`).run(
        completedScans.length,
        failedCount,
        batchId
      );
    } catch (err) {
      failedCount++;
      lastError = err.message;
      appendBatchLog(batchId, `FAILED ${acc.account_name} (${acc.account_id}): ${err.message}`);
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
      db.prepare(`UPDATE scan_batches SET completed_accounts = ?, failed_accounts = ? WHERE id = ?`).run(
        completedScans.length,
        failedCount,
        batchId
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

  appendBatchLog(batchId, `Batch finished with status ${batchStatus} (${completedScans.length}/${accounts.length} succeeded).`);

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
  if (typeof onComplete === 'function') {
    await onComplete({ batch, scans: completedScans, prowlerInstalled: prowlerReady, lastError });
  }
  return { batch, scans: completedScans, prowlerInstalled: prowlerReady, lastError };
}

// Independent FIFO queues & active sets for Manual Trigger vs Scheduled Jobs
const laneState = {
  MANUAL: { queue: [], active: new Map() },     // active: batchId -> job meta
  SCHEDULED: { queue: [], active: new Map() },
};

function getLaneMaxConcurrency(lane) {
  const settings = getProcessingSettings();
  const mode = lane === 'SCHEDULED' ? settings.scheduled_job_mode : settings.manual_trigger_mode;
  return mode === 'PARALLEL' ? 2 : 1;
}

function getLaneMode(lane) {
  const settings = getProcessingSettings();
  return lane === 'SCHEDULED' ? settings.scheduled_job_mode : settings.manual_trigger_mode;
}

function buildClientAndAccountLabels(accounts) {
  const clientNameSet = new Set();
  const accountLabelList = [];
  for (const acc of accounts) {
    const cli = db.prepare('SELECT name FROM clients WHERE id = ?').get(acc.client_id);
    if (cli?.name) clientNameSet.add(cli.name);
    accountLabelList.push(`${acc.account_name} (${acc.account_id})`);
  }
  return {
    clientNames: Array.from(clientNameSet).join(', '),
    accountNames: accountLabelList.join(', '),
  };
}

function syncQueuePositions(lane) {
  const st = laneState[lane];
  const stmt = db.prepare(`UPDATE scan_batches SET queue_position = ? WHERE id = ?`);
  st.queue.forEach((job, idx) => {
    stmt.run(idx + 1, job.batchId);
  });
}

function getCurrentlyProcessingList(lane) {
  return Array.from(laneState[lane].active.values()).map((j) => ({
    batch_id: j.batchId,
    name: j.name,
    client_names: j.clientNames,
    account_names: j.accountNames,
    started_at: j.processingStartedAt,
  }));
}

export function getQueueStatus() {
  const settings = getProcessingSettings();
  const formatLane = (lane) => {
    const st = laneState[lane];
    const mode = lane === 'SCHEDULED' ? settings.scheduled_job_mode : settings.manual_trigger_mode;
    const active = getCurrentlyProcessingList(lane);
    const pending = st.queue.map((j, idx) => ({
      batch_id: j.batchId,
      name: j.name,
      client_names: j.clientNames,
      account_names: j.accountNames,
      queue_position: idx + 1,
      queued_at: j.queuedAt,
      triggered_by: j.triggeredBy,
      currently_processing: active,
      acknowledgement: `Queued at position #${idx + 1}. Processing will start automatically when the current ${lane === 'SCHEDULED' ? 'scheduled' : 'manual'} report completes.`,
    }));
    return {
      mode,
      max_concurrency: mode === 'PARALLEL' ? 2 : 1,
      active,
      pending,
    };
  };
  return {
    settings: {
      manual_trigger_mode: settings.manual_trigger_mode,
      scheduled_job_mode: settings.scheduled_job_mode,
      updated_by: settings.updated_by,
      updated_at: settings.updated_at,
    },
    manual: formatLane('MANUAL'),
    scheduled: formatLane('SCHEDULED'),
  };
}

export function drainQueue(lane) {
  const st = laneState[lane];
  if (!st) return;
  const maxConcurrency = getLaneMaxConcurrency(lane);

  while (st.active.size < maxConcurrency && st.queue.length > 0) {
    const job = st.queue.shift();
    const now = new Date().toISOString();
    job.processingStartedAt = now;
    st.active.set(job.batchId, job);

    db.prepare(
      `UPDATE scan_batches SET status = 'RUNNING', queue_position = 0, processing_started_at = ?, started_at = ? WHERE id = ?`
    ).run(now, now, job.batchId);
    for (const acc of job.accounts) {
      db.prepare(`UPDATE aws_accounts SET last_scan_status = 'RUNNING', updated_at = ? WHERE id = ?`).run(now, acc.id);
    }
    appendBatchLog(job.batchId, `Dequeued and started processing (${lane} mode: ${getLaneMode(lane)}, active: ${st.active.size}/${maxConcurrency}).`);

    setImmediate(() => {
      runBatchWorker({
        batchId: job.batchId,
        name: job.name,
        triggerType: job.triggerType,
        triggeredBy: job.triggeredBy,
        accounts: job.accounts,
        regionsOverride: job.regionsOverride,
        preferMode: job.preferMode,
        sendAckEmail: job.sendAckEmail,
        onComplete: job.onComplete,
      })
        .catch((err) => {
          appendBatchLog(job.batchId, `FATAL WORKER ERROR: ${err.message}`);
          db.prepare(`UPDATE scan_batches SET status = 'FAILED', queue_position = 0, completed_at = ? WHERE id = ?`).run(
            new Date().toISOString(),
            job.batchId
          );
          for (const acc of job.accounts) {
            db.prepare(`UPDATE aws_accounts SET last_scan_status = 'FAILED', updated_at = ? WHERE id = ?`).run(
              new Date().toISOString(),
              acc.id
            );
          }
        })
        .finally(() => {
          st.active.delete(job.batchId);
          syncQueuePositions(lane);
          drainQueue(lane);
        });
    });
  }

  syncQueuePositions(lane);
}

function createBatchRecord({
  name,
  triggerType,
  scheduleId,
  triggeredBy,
  targetScope,
  accounts,
  regionsOverride = null,
  preferMode = 'AUTO',
  sendAckEmail = true,
  initialStatus = 'QUEUED',
}) {
  const batchId = safeId('batch');
  const now = new Date().toISOString();
  const lane = triggerType === 'SCHEDULED' ? 'SCHEDULED' : 'MANUAL';
  const { clientNames, accountNames } = buildClientAndAccountLabels(accounts);

  db.prepare(
    `INSERT INTO scan_batches (
      id, name, trigger_type, schedule_id, triggered_by, target_scope,
      total_accounts, completed_accounts, failed_accounts, status, progress_log,
      queue_lane, client_names, account_names, account_ids_json, regions_override_json,
      prefer_mode, send_ack_email, queue_position, queued_at, processing_started_at, started_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, '', ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
  ).run(
    batchId,
    name,
    triggerType,
    scheduleId,
    triggeredBy,
    targetScope,
    accounts.length,
    initialStatus,
    lane,
    clientNames,
    accountNames,
    JSON.stringify(accounts.map((a) => a.id)),
    JSON.stringify(regionsOverride || []),
    preferMode,
    sendAckEmail ? 1 : 0,
    now,
    initialStatus === 'RUNNING' ? now : null,
    now
  );

  for (const acc of accounts) {
    if (initialStatus === 'RUNNING') {
      db.prepare(`UPDATE aws_accounts SET last_scan_status = 'RUNNING', updated_at = ? WHERE id = ?`).run(now, acc.id);
    } else {
      db.prepare(`UPDATE aws_accounts SET last_scan_status = 'QUEUED', updated_at = ? WHERE id = ? AND last_scan_status != 'RUNNING'`).run(now, acc.id);
    }
  }
  return { batchId, lane, clientNames, accountNames, queuedAt: now };
}

/**
 * Enqueues a scan batch under its independent lane (MANUAL vs SCHEDULED) and starts immediately
 * if a concurrency slot is available (Queue = 1, Parallel = 2).
 */
export function startScanBatchAsync({
  name,
  triggerType = 'MANUAL',
  scheduleId = null,
  triggeredBy = 'system',
  targetScope = 'CUSTOM',
  accountIds = [],
  regionsOverride = null,
  preferMode = 'AUTO',
  sendAckEmail = true,
  onComplete = null,
}) {
  const accounts = accountIds
    .map((id) => db.prepare('SELECT * FROM aws_accounts WHERE id = ? AND is_active = 1').get(id))
    .filter(Boolean);

  if (accounts.length === 0) {
    throw new Error('No active AWS accounts matched the scan target.');
  }

  const { batchId, lane, clientNames, accountNames, queuedAt } = createBatchRecord({
    name,
    triggerType,
    scheduleId,
    triggeredBy,
    targetScope,
    accounts,
    regionsOverride,
    preferMode,
    sendAckEmail,
    initialStatus: 'QUEUED',
  });

  const job = {
    batchId,
    name,
    triggerType,
    triggeredBy,
    accounts,
    regionsOverride,
    preferMode,
    sendAckEmail,
    onComplete,
    clientNames,
    accountNames,
    queuedAt,
    processingStartedAt: null,
  };

  laneState[lane].queue.push(job);
  drainQueue(lane);

  const batch = db.prepare('SELECT * FROM scan_batches WHERE id = ?').get(batchId);
  const queued = batch.status === 'QUEUED';
  const currentlyProcessing = getCurrentlyProcessingList(lane);
  const queuePosition = batch.queue_position || 0;
  const acknowledgement = queued
    ? `Request queued (#${queuePosition}) for ${clientNames} — ${accountNames}. Processing will start automatically when the current ${lane === 'SCHEDULED' ? 'scheduled' : 'manual'} report completes.`
    : `Processing started immediately for ${clientNames} — ${accountNames}.`;

  if (queued) {
    appendBatchLog(batchId, acknowledgement);
  }

  return {
    batch,
    account_ids: accounts.map((a) => a.id),
    async: true,
    queued,
    queue_lane: lane,
    queue_position: queuePosition,
    currently_processing: currentlyProcessing,
    acknowledgement,
  };
}

/**
 * Executes a scan batch synchronously (legacy helper).
 */
export async function executeScanBatch({
  name,
  triggerType = 'MANUAL',
  scheduleId = null,
  triggeredBy = 'system',
  targetScope = 'CUSTOM',
  accountIds = [],
  regionsOverride = null,
  preferMode = 'AUTO',
  sendAckEmail = true,
}) {
  const accounts = accountIds
    .map((id) => db.prepare('SELECT * FROM aws_accounts WHERE id = ? AND is_active = 1').get(id))
    .filter(Boolean);

  if (accounts.length === 0) {
    throw new Error('No active AWS accounts matched the scan target.');
  }

  const { batchId } = createBatchRecord({
    name,
    triggerType,
    scheduleId,
    triggeredBy,
    targetScope,
    accounts,
    regionsOverride,
    preferMode,
    sendAckEmail,
    initialStatus: 'RUNNING',
  });
  return runBatchWorker({
    batchId,
    name,
    triggerType,
    triggeredBy,
    accounts,
    regionsOverride,
    preferMode,
    sendAckEmail,
  });
}
