import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import multer from 'multer';
import cron from 'node-cron';
import { db, parseJsonSafe, logAudit, makeFindingKey, createNotification, getProcessingSettings } from '../db.js';
import {
  encryptSecret,
  maskSecret,
  hashPassword,
  verifyPassword,
  signToken,
  verifyToken,
  escapeHtml,
  safeId,
  REPORTS_DIR,
} from '../config.js';
import { AWS_REGIONS, AUTH_METHODS, ROLES } from '../constants.js';
import { parseProwlerCsv } from '../reports/csvParser.js';
import {
  getProwlerStatus,
  startScanBatchAsync,
  executeScanBatch,
  saveScanAndGenerateReports,
  regenerateClientConsolidatedReport,
  getQueueStatus,
  drainQueue,
} from '../services/scanner.js';
import { fetchEc2Inventory } from '../services/ec2Enricher.js';
import {
  getNotificationSettings,
  sendEmailNotification,
} from '../services/mailer.js';
import {
  registerScheduleTask,
  unregisterScheduleTask,
  triggerScheduleNow,
  getNextRunPreview,
} from '../services/scheduler.js';

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 25 * 1024 * 1024 } });

// --- Auth & RBAC Middleware ---
function getAuthUser(req) {
  let token = '';
  const authHeader = req.headers.authorization || '';
  if (authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  } else if (req.query.token && req.path.startsWith('/reports/download/')) {
    // Only allow query-string JWT on direct browser download/preview links to avoid leaking tokens on API calls
    token = String(req.query.token);
  }
  const payload = verifyToken(token);
  if (!payload) return null;
  const user = db.prepare('SELECT id, name, email, role, assigned_client_ids, is_active, session_timeout_minutes, token_version FROM users WHERE id = ?').get(payload.sub);
  if (!user || !user.is_active) return null;
  const currentTv = Number(user.token_version) || 1;
  // Treat legacy tokens missing `tv` as version 1 so any password reset/change revokes them immediately
  if (Number(payload.tv ?? 1) !== currentTv) return null;
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    is_active: user.is_active,
    session_timeout_minutes: Number(user.session_timeout_minutes) || 60,
    assigned_client_ids: parseJsonSafe(user.assigned_client_ids, []),
  };
}

function requireAuth(req, res, next) {
  const user = getAuthUser(req);
  if (!user) return res.status(401).json({ error: 'Authentication required' });
  req.user = user;
  next();
}

function requireRole(...allowed) {
  return (req, res, next) => {
    if (!req.user || !allowed.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions for this action' });
    }
    next();
  };
}

function canAccessClient(user, clientId) {
  if (!user) return false;
  if (user.role === ROLES.ADMIN || user.role === ROLES.ANALYST) return true;
  if (!user.assigned_client_ids || user.assigned_client_ids.length === 0) return true;
  return user.assigned_client_ids.includes(clientId);
}

function formatAccountRow(row) {
  const client = db.prepare('SELECT id, name, account_mode, consolidated_html_path, consolidated_generated_at FROM clients WHERE id = ?').get(row.client_id);
  const profile = row.centralized_profile_id
    ? db.prepare('SELECT id, name, iam_username, access_key_preview, hub_account_id FROM centralized_profiles WHERE id = ?').get(row.centralized_profile_id)
    : null;
  const latestScan = row.last_scan_id
    ? db.prepare('SELECT id, security_score, total_resources, clear_resources, total_findings, critical_count, high_count, medium_count, low_count, network_exposure_count, mode, status, xlsx_path, html_path, completed_at FROM scans WHERE id = ?').get(row.last_scan_id)
    : null;

  return {
    id: row.id,
    client_id: row.client_id,
    client_name: client?.name || '',
    client_account_mode: client?.account_mode || 'MULTI',
    client_consolidated_html: client?.consolidated_html_path || null,
    account_id: row.account_id,
    account_name: row.account_name,
    auth_method: row.auth_method,
    iam_username: row.iam_username,
    access_key_preview: row.access_key_preview,
    has_credentials: Boolean(row.access_key_id_enc && row.secret_access_key_enc),
    centralized_profile_id: row.centralized_profile_id,
    centralized_profile: profile,
    role_arn: row.role_arn,
    external_id: row.external_id,
    role_session_name: row.role_session_name,
    regions: parseJsonSafe(row.regions, ['ap-south-1']),
    environment: row.environment,
    is_active: Boolean(row.is_active),
    last_scan_id: row.last_scan_id,
    last_scan_at: row.last_scan_at,
    last_scan_status: row.last_scan_status,
    latest_scan: latestScan,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

// --- Public Auth (with lightweight brute-force rate limit) ---
const loginAttempts = new Map(); // key -> { count, resetAt }
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILS = 15;

function getLoginRateKey(req, email) {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  return `${ip}::${String(email || '').trim().toLowerCase()}`;
}

router.post('/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }
  const rateKey = getLoginRateKey(req, email);
  const nowMs = Date.now();
  const entry = loginAttempts.get(rateKey);
  if (entry && entry.resetAt > nowMs && entry.count >= LOGIN_MAX_FAILS) {
    return res.status(429).json({ error: 'Too many failed login attempts. Please wait 15 minutes and try again.' });
  }
  const user = db.prepare('SELECT * FROM users WHERE lower(email) = lower(?)').get(String(email).trim());
  if (!user || !user.is_active || !verifyPassword(password, user.password_hash)) {
    const cur = entry && entry.resetAt > nowMs ? entry : { count: 0, resetAt: nowMs + LOGIN_WINDOW_MS };
    cur.count += 1;
    loginAttempts.set(rateKey, cur);
    if (loginAttempts.size > 5000) {
      for (const [k, v] of loginAttempts.entries()) {
        if (v.resetAt <= nowMs) loginAttempts.delete(k);
      }
    }
    return res.status(401).json({ error: 'Invalid email or password.' });
  }
  loginAttempts.delete(rateKey);
  const timeoutMinutes = Math.min(10080, Math.max(1, Number(user.session_timeout_minutes) || 60));
  const tokenVersion = Number(user.token_version) || 1;
  const now = new Date().toISOString();
  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now, user.id);
  const token = signToken({ sub: user.id, role: user.role, email: user.email, tv: tokenVersion }, timeoutMinutes * 60);
  logAudit(user.email, 'USER_LOGIN', 'user', user.id, `Authenticated via password (session: ${timeoutMinutes}m)`);

  res.json({
    token,
    session_timeout_minutes: timeoutMinutes,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      session_timeout_minutes: timeoutMinutes,
      assigned_client_ids: parseJsonSafe(user.assigned_client_ids, []),
    },
  });
});

// --- Password Policy & Single-Use Reset Token Helpers ---
const RESET_TOKEN_TTL_MINUTES = 30;
const forgotAttempts = new Map();

function hashResetToken(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken || '')).digest('hex');
}

function validatePassword(password, confirmPassword = undefined) {
  if (!password || String(password).length < 8) {
    return 'Password must be at least 8 characters.';
  }
  if (confirmPassword !== undefined && String(password) !== String(confirmPassword)) {
    return 'Password and confirmation do not match.';
  }
  return null;
}

function getAppBaseUrl(req) {
  if (process.env.APP_BASE_URL) return process.env.APP_BASE_URL.replace(/\/+$/, '');
  const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim().replace(/\/+$/, ''))
    .filter(Boolean);
  const origin = (req.get('origin') || '').trim().replace(/\/+$/, '');
  if (allowedOrigins.length > 0) {
    if (origin && allowedOrigins.includes(origin)) return origin;
    return allowedOrigins[0];
  }
  const rawHost = String(req.get('host') || '').trim();
  const safeHost = /^[a-zA-Z0-9.-]+(?::\d{1,5})?$/.test(rawHost) ? rawHost : `localhost:${process.env.PORT || 4000}`;
  const proto = req.protocol === 'https' ? 'https' : 'http';
  // Only trust Origin when it matches the validated Host header (prevents reset-link poisoning)
  if (origin && /^https?:\/\//i.test(origin)) {
    try {
      const parsed = new URL(origin);
      if (parsed.host === safeHost) return `${parsed.protocol}//${parsed.host}`;
    } catch {
      // fall through to host
    }
  }
  return `${proto}://${safeHost}`;
}

async function issueAndEmailPasswordReset({ user, requestedBy, req }) {
  const now = new Date();
  const nowIso = now.toISOString();
  const expiresAt = new Date(now.getTime() + RESET_TOKEN_TTL_MINUTES * 60 * 1000).toISOString();
  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashResetToken(rawToken);
  const tokenId = safeId('rst');

  // Invalidate any previous unused reset tokens for this user
  db.prepare(`UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL`).run(nowIso, user.id);
  db.prepare(
    `INSERT INTO password_reset_tokens (id, user_id, token_hash, requested_by, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(tokenId, user.id, tokenHash, requestedBy, expiresAt, nowIso);

  const resetUrl = `${getAppBaseUrl(req)}/?reset_token=${encodeURIComponent(rawToken)}`;
  const mailResult = await sendEmailNotification({
    recipientsOverride: user.email,
    subject: '[Shellkode Security Audit] Password Reset Request',
    textBody: [
      `Hello ${user.name},`,
      '',
      `A password reset link was requested for your Shellkode Security Audit account (${user.email}).`,
      `Reset your password using this single-use link (expires in ${RESET_TOKEN_TTL_MINUTES} minutes):`,
      resetUrl,
      '',
      'If you did not request this reset, you can safely ignore this email.',
    ].join('\n'),
    htmlBody: `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:600px;margin:0 auto;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
      <div style="background:linear-gradient(135deg,#090d16 0%,#1e1b4b 100%);color:#fff;padding:22px 24px;">
        <h2 style="margin:0;font-size:18px;">Shellkode Security Audit</h2>
        <p style="margin:4px 0 0;font-size:12px;color:#cbd5e1;">Password Reset Request</p>
      </div>
      <div style="padding:24px;font-size:13px;color:#0f172a;line-height:1.6;">
        <p>Hello <strong>${escapeHtml(user.name)}</strong>,</p>
        <p>A password reset was requested for your account (<strong>${escapeHtml(user.email)}</strong>). Click the button below to choose a new password. This link can only be used <strong>once</strong> and expires in <strong>${RESET_TOKEN_TTL_MINUTES} minutes</strong>.</p>
        <p style="margin:24px 0;">
          <a href="${escapeHtml(resetUrl)}" style="display:inline-block;padding:11px 22px;background:#4f46e5;color:#fff;text-decoration:none;border-radius:8px;font-weight:700;">Reset Password</a>
        </p>
        <p style="font-size:11px;color:#64748b;word-break:break-all;">Or copy this link into your browser:<br>${escapeHtml(resetUrl)}</p>
        <p style="font-size:11px;color:#64748b;margin-top:18px;">If you did not request this reset, you can safely ignore this email. Your current password remains unchanged.</p>
      </div>
    </div>`,
  });

  logAudit(requestedBy, 'PASSWORD_RESET_LINK_ISSUED', 'user', user.id, `${user.email} (mail: ${mailResult.status})`);
  return { mailResult, expiresAt };
}

router.post('/auth/forgot-password', async (req, res) => {
  const genericMsg =
    'If an active account matches that username or email address, a password reset link has been sent to the registered email address.';
  const rawIdentifier = String(req.body?.identifier ?? req.body?.email ?? req.body?.username ?? '').trim();
  if (!rawIdentifier) {
    return res.status(400).json({ error: 'Please enter your username or registered email address.' });
  }

  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  const nowMs = Date.now();
  const entry = forgotAttempts.get(ip);
  if (entry && entry.resetAt > nowMs && entry.count >= 10) {
    return res.status(429).json({ error: 'Too many reset requests. Please wait 15 minutes and try again.' });
  }
  const cur = entry && entry.resetAt > nowMs ? entry : { count: 0, resetAt: nowMs + LOGIN_WINDOW_MS };
  cur.count += 1;
  forgotAttempts.set(ip, cur);
  if (forgotAttempts.size > 5000) {
    for (const [k, v] of forgotAttempts.entries()) {
      if (v.resetAt <= nowMs) forgotAttempts.delete(k);
    }
  }

  try {
    const user = db
      .prepare('SELECT * FROM users WHERE (lower(email) = lower(?) OR lower(name) = lower(?)) AND is_active = 1 LIMIT 1')
      .get(rawIdentifier, rawIdentifier);
    if (user) {
      await issueAndEmailPasswordReset({ user, requestedBy: 'self-service', req });
    }
  } catch {
    // Never disclose whether account exists or leak mail errors on forgot-password
  }

  res.json({ success: true, message: genericMsg });
});

router.get('/auth/reset-password/verify', (req, res) => {
  const rawToken = String(req.query.token || '').trim();
  if (!rawToken) return res.status(400).json({ valid: false, error: 'Reset token is missing.' });
  const tokenHash = hashResetToken(rawToken);
  const row = db.prepare('SELECT id, user_id, expires_at, used_at FROM password_reset_tokens WHERE token_hash = ?').get(tokenHash);
  if (!row) return res.status(400).json({ valid: false, error: 'This password reset link is invalid.' });
  if (row.used_at) return res.status(400).json({ valid: false, error: 'This password reset link has already been used.' });
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    return res.status(400).json({ valid: false, error: 'This password reset link has expired. Please request a new one.' });
  }
  const user = db.prepare('SELECT id, is_active FROM users WHERE id = ?').get(row.user_id);
  if (!user || !user.is_active) {
    return res.status(400).json({ valid: false, error: 'This account is inactive or no longer exists.' });
  }
  res.json({ valid: true, expires_at: row.expires_at });
});

router.post('/auth/reset-password', (req, res) => {
  const { token, password, confirm_password } = req.body || {};
  const rawToken = String(token || '').trim();
  if (!rawToken) return res.status(400).json({ error: 'Reset token is required.' });

  const pwError = validatePassword(password, confirm_password);
  if (pwError) return res.status(400).json({ error: pwError });

  const tokenHash = hashResetToken(rawToken);
  const row = db.prepare('SELECT * FROM password_reset_tokens WHERE token_hash = ?').get(tokenHash);
  if (!row) return res.status(400).json({ error: 'This password reset link is invalid.' });
  if (row.used_at) return res.status(400).json({ error: 'This password reset link has already been used.' });
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    return res.status(400).json({ error: 'This password reset link has expired. Please request a new one.' });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(row.user_id);
  if (!user || !user.is_active) {
    return res.status(400).json({ error: 'This account is inactive or no longer exists.' });
  }

  const nowIso = new Date().toISOString();
  db.exec('BEGIN');
  try {
    db.prepare(`UPDATE users SET password_hash = ?, token_version = COALESCE(token_version, 1) + 1 WHERE id = ?`).run(
      hashPassword(password),
      user.id
    );
    db.prepare(`UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL`).run(nowIso, user.id);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  logAudit(user.email, 'PASSWORD_RESET_COMPLETED', 'user', user.id, 'Password reset via single-use token; existing sessions revoked');
  res.json({
    success: true,
    message: 'Your password has been reset successfully. Existing sessions were signed out. Please sign in with your new password.',
  });
});

router.get('/auth/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// --- Metadata ---
router.get('/meta/regions', requireAuth, (req, res) => {
  res.json({ regions: AWS_REGIONS });
});

router.get('/meta/system-status', requireAuth, async (req, res) => {
  const prowler = await getProwlerStatus(req.query.refresh === '1');
  const isViewer = req.user.role === ROLES.VIEWER;
  res.json({
    prowler_installed: prowler.installed,
    prowler_version: isViewer ? null : prowler.version,
    prowler_bin: isViewer ? null : prowler.bin,
    auth_methods: Object.values(AUTH_METHODS),
    roles: Object.values(ROLES),
    total_regions: AWS_REGIONS.length,
  });
});

// --- Dashboard Summary & Admin Overview ---
router.get('/dashboard/summary', requireAuth, (req, res) => {
  const allAccounts = db.prepare('SELECT * FROM aws_accounts WHERE is_active = 1 ORDER BY account_name ASC').all();
  const visibleAccounts = allAccounts.filter((a) => canAccessClient(req.user, a.client_id)).map(formatAccountRow);

  const clientIds = [...new Set(visibleAccounts.map((a) => a.client_id))];
  const allClients = db
    .prepare('SELECT * FROM clients ORDER BY name ASC')
    .all()
    .filter((c) => canAccessClient(req.user, c.id));

  let totalCritical = 0;
  let totalHigh = 0;
  let totalMedium = 0;
  let totalLow = 0;
  let totalFindings = 0;
  let scoreSum = 0;
  let scoredCount = 0;

  const accountMetrics = visibleAccounts.map((a) => {
    const ls = a.latest_scan;
    const c = ls?.critical_count || 0;
    const h = ls?.high_count || 0;
    const m = ls?.medium_count || 0;
    const l = ls?.low_count || 0;
    const tot = ls?.total_findings || 0;
    const score = ls?.security_score ?? 100;
    totalCritical += c;
    totalHigh += h;
    totalMedium += m;
    totalLow += l;
    totalFindings += tot;
    if (ls) {
      scoreSum += score;
      scoredCount++;
    }
    return {
      id: a.id,
      client_id: a.client_id,
      client_name: a.client_name,
      client_account_mode: a.client_account_mode,
      account_id: a.account_id,
      account_name: a.account_name,
      label: `${a.client_name} · ${a.account_name}`,
      auth_method: a.auth_method,
      regions: a.regions,
      critical: c,
      high: h,
      medium: m,
      low: l,
      total: tot,
      score,
      last_scan_at: ls?.completed_at || null,
      last_scan_id: ls?.id || null,
      mode: ls?.mode || null,
      status: a.last_scan_status,
      xlsx_available: Boolean(ls?.xlsx_path),
      html_available: Boolean(ls?.html_path),
      consolidated_html_available: Boolean(a.client_consolidated_html),
    };
  });

  const activeSchedules = db.prepare('SELECT COUNT(*) AS cnt FROM schedules WHERE is_enabled = 1').get().cnt;

  res.json({
    kpis: {
      total_clients: allClients.length,
      multi_account_clients: allClients.filter((c) => c.account_mode === 'MULTI').length,
      single_account_clients: allClients.filter((c) => c.account_mode === 'SINGLE').length,
      total_accounts: visibleAccounts.length,
      total_critical: totalCritical,
      total_high: totalHigh,
      total_medium: totalMedium,
      total_low: totalLow,
      total_findings: totalFindings,
      avg_score: scoredCount > 0 ? Math.round(scoreSum / scoredCount) : 100,
      active_schedules: activeSchedules,
    },
    critical_chart_data: [...accountMetrics].sort((a, b) => b.critical - a.critical || b.high - a.high),
    accounts: accountMetrics,
    accessible_clients: allClients.map((c) => ({
      id: c.id,
      name: c.name,
      account_mode: c.account_mode,
      consolidated_html_path: c.consolidated_html_path,
      consolidated_generated_at: c.consolidated_generated_at,
    })),
    client_count_covered: clientIds.length,
  });
});

router.get('/dashboard/admin-overview', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const clients = db.prepare('SELECT * FROM clients ORDER BY name ASC').all();
  const accounts = db.prepare('SELECT * FROM aws_accounts WHERE is_active = 1').all().map(formatAccountRow);

  const clientStats = clients.map((c) => {
    const cAccs = accounts.filter((a) => a.client_id === c.id);
    const crit = cAccs.reduce((s, a) => s + (a.latest_scan?.critical_count || 0), 0);
    const high = cAccs.reduce((s, a) => s + (a.latest_scan?.high_count || 0), 0);
    const med = cAccs.reduce((s, a) => s + (a.latest_scan?.medium_count || 0), 0);
    const low = cAccs.reduce((s, a) => s + (a.latest_scan?.low_count || 0), 0);
    const total = crit + high + med + low;
    const weightedRisk = crit * 10 + high * 4 + med * 1;
    const scanned = cAccs.filter((a) => a.latest_scan);
    const avgScore = scanned.length
      ? Math.round(scanned.reduce((s, a) => s + (a.latest_scan.security_score || 0), 0) / scanned.length)
      : 100;

    return {
      client_id: c.id,
      client_name: c.name,
      account_mode: c.account_mode,
      account_count: cAccs.length,
      auth_methods: [...new Set(cAccs.map((a) => a.auth_method))],
      critical: crit,
      high,
      medium: med,
      low,
      total,
      weighted_risk: weightedRisk,
      avg_score: avgScore,
      consolidated_html_available: Boolean(c.consolidated_html_path),
      consolidated_generated_at: c.consolidated_generated_at,
    };
  });

  clientStats.sort((a, b) => b.critical - a.critical || b.high - a.high || b.total - a.total);
  const highestRiskClient = clientStats[0] || null;

  const recentBatches = db.prepare('SELECT * FROM scan_batches ORDER BY started_at DESC LIMIT 10').all();

  res.json({
    highest_risk_client: highestRiskClient,
    client_stats: clientStats,
    accounts: accounts.map((a) => ({
      id: a.id,
      client_id: a.client_id,
      client_name: a.client_name,
      client_account_mode: a.client_account_mode,
      account_id: a.account_id,
      account_name: a.account_name,
      auth_method: a.auth_method,
      regions: a.regions,
      critical: a.latest_scan?.critical_count || 0,
      high: a.latest_scan?.high_count || 0,
      medium: a.latest_scan?.medium_count || 0,
      low: a.latest_scan?.low_count || 0,
      total: a.latest_scan?.total_findings || 0,
      score: a.latest_scan?.security_score ?? 100,
      last_scan_at: a.latest_scan?.completed_at || null,
      last_scan_id: a.latest_scan?.id || null,
      status: a.last_scan_status,
    })),
    recent_batches: recentBatches,
  });
});

// --- Clients CRUD (with SINGLE / MULTI account toggle) ---
router.get('/clients', requireAuth, (req, res) => {
  const clients = db
    .prepare('SELECT * FROM clients ORDER BY name ASC')
    .all()
    .filter((c) => canAccessClient(req.user, c.id))
    .map((c) => {
      const accountCount = db.prepare('SELECT COUNT(*) AS cnt FROM aws_accounts WHERE client_id = ?').get(c.id).cnt;
      return { ...c, account_count: accountCount };
    });
  res.json({ clients });
});

router.post('/clients', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const { name, description = '', account_mode = 'MULTI', contact_email = '' } = req.body || {};
  if (!name || !String(name).trim()) {
    return res.status(400).json({ error: 'Client Name is mandatory.' });
  }
  const mode = account_mode === 'SINGLE' ? 'SINGLE' : 'MULTI';
  const id = safeId('cli');
  const now = new Date().toISOString();
  try {
    db.prepare(
      `INSERT INTO clients (id, name, description, account_mode, contact_email, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, String(name).trim(), String(description).trim(), mode, String(contact_email).trim(), now, now);
    logAudit(req.user.email, 'CLIENT_CREATED', 'client', id, `${name} (${mode})`);
    res.status(201).json({ client: db.prepare('SELECT * FROM clients WHERE id = ?').get(id) });
  } catch (err) {
    res.status(400).json({ error: err.message.includes('UNIQUE') ? 'Client name already exists.' : err.message });
  }
});

router.put('/clients/:id', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const existing = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Client not found.' });
  const name = req.body.name !== undefined ? String(req.body.name).trim() : existing.name;
  const description = req.body.description !== undefined ? String(req.body.description).trim() : existing.description;
  const account_mode = req.body.account_mode === 'SINGLE' ? 'SINGLE' : req.body.account_mode === 'MULTI' ? 'MULTI' : existing.account_mode;
  const contact_email = req.body.contact_email !== undefined ? String(req.body.contact_email).trim() : existing.contact_email;
  if (!name) return res.status(400).json({ error: 'Client Name cannot be empty.' });

  const now = new Date().toISOString();
  db.prepare(
    `UPDATE clients SET name = ?, description = ?, account_mode = ?, contact_email = ?, updated_at = ? WHERE id = ?`
  ).run(name, description, account_mode, contact_email, now, existing.id);
  if (account_mode !== existing.account_mode || name !== existing.name) {
    regenerateClientConsolidatedReport(existing.id);
  }
  logAudit(req.user.email, 'CLIENT_UPDATED', 'client', existing.id, `${name} (${account_mode})`);
  res.json({ client: db.prepare('SELECT * FROM clients WHERE id = ?').get(existing.id) });
});

router.delete('/clients/:id', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const existing = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Client not found.' });
  db.prepare('DELETE FROM clients WHERE id = ?').run(existing.id);
  logAudit(req.user.email, 'CLIENT_DELETED', 'client', existing.id, existing.name);
  res.json({ success: true });
});

// --- Centralized IAM User Profiles ---
router.get('/centralized-profiles', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const profiles = db
    .prepare('SELECT id, name, description, hub_account_id, iam_username, access_key_preview, default_role_name, default_external_id, created_at, updated_at FROM centralized_profiles ORDER BY name ASC')
    .all();
  res.json({ profiles });
});

router.post('/centralized-profiles', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const { name, description = '', hub_account_id = '', iam_username = '', access_key_id, secret_access_key, default_role_name = 'ProwlerReadOnlyAuditRole', default_external_id = '' } = req.body || {};
  if (!name || !access_key_id || !secret_access_key) {
    return res.status(400).json({ error: 'Profile Name, Access Key ID, and Secret Access Key are mandatory.' });
  }
  const id = safeId('prof');
  const now = new Date().toISOString();
  try {
    db.prepare(
      `INSERT INTO centralized_profiles (id, name, description, hub_account_id, iam_username, access_key_id_enc, secret_access_key_enc, default_role_name, default_external_id, access_key_preview, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      String(name).trim(),
      String(description).trim(),
      String(hub_account_id).trim(),
      String(iam_username).trim(),
      encryptSecret(String(access_key_id).trim()),
      encryptSecret(String(secret_access_key).trim()),
      String(default_role_name).trim(),
      String(default_external_id).trim(),
      maskSecret(String(access_key_id).trim(), 4, 4),
      now,
      now
    );
    logAudit(req.user.email, 'CENTRALIZED_PROFILE_CREATED', 'centralized_profile', id, name);
    res.status(201).json({
      profile: db.prepare('SELECT id, name, description, hub_account_id, iam_username, access_key_preview, default_role_name, default_external_id, created_at, updated_at FROM centralized_profiles WHERE id = ?').get(id),
    });
  } catch (err) {
    res.status(400).json({ error: err.message.includes('UNIQUE') ? 'Profile name already exists.' : err.message });
  }
});

router.delete('/centralized-profiles/:id', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  db.prepare('DELETE FROM centralized_profiles WHERE id = ?').run(req.params.id);
  logAudit(req.user.email, 'CENTRALIZED_PROFILE_DELETED', 'centralized_profile', req.params.id, '');
  res.json({ success: true });
});

// --- AWS Accounts CRUD (dynamic mandatory validation per Auth Method) ---
function validateAccountInput(body, isUpdate = false, existing = null) {
  const client_id = body.client_id ?? existing?.client_id;
  const account_id = String(body.account_id ?? existing?.account_id ?? '').trim();
  const account_name = String(body.account_name ?? existing?.account_name ?? '').trim();
  const auth_method = body.auth_method ?? existing?.auth_method;
  const regions = Array.isArray(body.regions) ? body.regions.filter(Boolean) : parseJsonSafe(existing?.regions || '[]', []);

  if (!client_id) return 'Client selection is mandatory.';
  if (!/^\d{12}$/.test(account_id)) return 'AWS Account ID is mandatory and must be exactly 12 digits.';
  if (!account_name) return 'Account Name is mandatory.';
  if (!Object.values(AUTH_METHODS).includes(auth_method)) {
    return 'Authentication Method must be IAM_USER, CENTRALIZED_IAM_USER, or IAM_ROLE.';
  }
  if (!regions || regions.length === 0) return 'At least one AWS region must be selected.';

  if (auth_method === AUTH_METHODS.IAM_USER) {
    const hasExistingKeys = Boolean(existing?.access_key_id_enc && existing?.secret_access_key_enc);
    const hasNewKeys = Boolean(body.access_key_id && body.secret_access_key);
    if (!isUpdate && !hasNewKeys) {
      return 'Access Key ID and Secret Access Key are mandatory for IAM User authentication.';
    }
    if (isUpdate && !hasExistingKeys && !hasNewKeys) {
      return 'Access Key ID and Secret Access Key are mandatory when switching to IAM User authentication.';
    }
  } else if (auth_method === AUTH_METHODS.CENTRALIZED_IAM_USER) {
    const profileId = body.centralized_profile_id ?? existing?.centralized_profile_id;
    if (!profileId) {
      return 'Centralized IAM Profile selection is mandatory for Centralized IAM User authentication.';
    }
    const profile = db.prepare('SELECT id FROM centralized_profiles WHERE id = ?').get(profileId);
    if (!profile) return 'Selected Centralized IAM Profile does not exist.';
  } else if (auth_method === AUTH_METHODS.IAM_ROLE) {
    const roleArn = String(body.role_arn ?? existing?.role_arn ?? '').trim();
    if (!roleArn || !roleArn.startsWith('arn:aws:iam::')) {
      return 'Valid Role ARN (arn:aws:iam::<account-id>:role/<role-name>) is mandatory for IAM Role authentication.';
    }
  }

  return null;
}

router.get('/accounts', requireAuth, (req, res) => {
  const { client_id, auth_method } = req.query;
  let rows = db.prepare('SELECT * FROM aws_accounts ORDER BY account_name ASC').all();
  rows = rows.filter((r) => canAccessClient(req.user, r.client_id));
  if (client_id && client_id !== 'ALL') rows = rows.filter((r) => r.client_id === client_id);
  if (auth_method && auth_method !== 'ALL') rows = rows.filter((r) => r.auth_method === auth_method);
  res.json({ accounts: rows.map(formatAccountRow) });
});

router.post('/accounts', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const err = validateAccountInput(req.body || {}, false, null);
  if (err) return res.status(400).json({ error: err });

  const b = req.body;
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(b.client_id);
  if (!client) return res.status(404).json({ error: 'Selected client not found.' });

  if (client.account_mode === 'SINGLE') {
    const cnt = db.prepare('SELECT COUNT(*) AS cnt FROM aws_accounts WHERE client_id = ?').get(client.id).cnt;
    if (cnt >= 1) {
      return res.status(400).json({
        error: `${client.name} is configured as a Single-Account client. Toggle it to Multi-Account first to add additional AWS accounts.`,
      });
    }
  }

  const id = safeId('acc');
  const now = new Date().toISOString();
  const accessKey = String(b.access_key_id || '').trim();
  const secretKey = String(b.secret_access_key || '').trim();

  try {
    db.prepare(
      `INSERT INTO aws_accounts (
        id, client_id, account_id, account_name, auth_method,
        iam_username, access_key_id_enc, secret_access_key_enc, access_key_preview,
        centralized_profile_id, role_arn, external_id, role_session_name,
        regions, environment, is_active, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
    ).run(
      id,
      b.client_id,
      String(b.account_id).trim(),
      String(b.account_name).trim(),
      b.auth_method,
      String(b.iam_username || '').trim(),
      accessKey ? encryptSecret(accessKey) : '',
      secretKey ? encryptSecret(secretKey) : '',
      accessKey ? maskSecret(accessKey, 4, 4) : '',
      b.auth_method === AUTH_METHODS.CENTRALIZED_IAM_USER ? b.centralized_profile_id : null,
      String(b.role_arn || '').trim(),
      String(b.external_id || '').trim(),
      String(b.role_session_name || 'ProwlerAuditSession').trim(),
      JSON.stringify(b.regions),
      String(b.environment || 'Production').trim(),
      now,
      now
    );

    logAudit(req.user.email, 'ACCOUNT_CREATED', 'aws_account', id, `${b.account_name} (${b.account_id}) via ${b.auth_method}`);
    res.status(201).json({ account: formatAccountRow(db.prepare('SELECT * FROM aws_accounts WHERE id = ?').get(id)) });
  } catch (e) {
    res.status(400).json({ error: e.message.includes('UNIQUE') ? 'This AWS Account ID is already added to the client.' : e.message });
  }
});

router.put('/accounts/:id', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const existing = db.prepare('SELECT * FROM aws_accounts WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Account not found.' });

  const err = validateAccountInput(req.body || {}, true, existing);
  if (err) return res.status(400).json({ error: err });

  const b = req.body;
  const newAccessKey = b.access_key_id ? String(b.access_key_id).trim() : '';
  const newSecretKey = b.secret_access_key ? String(b.secret_access_key).trim() : '';
  const authMethod = b.auth_method ?? existing.auth_method;
  const now = new Date().toISOString();

  db.prepare(
    `UPDATE aws_accounts SET
      client_id = ?, account_id = ?, account_name = ?, auth_method = ?,
      iam_username = ?, access_key_id_enc = ?, secret_access_key_enc = ?, access_key_preview = ?,
      centralized_profile_id = ?, role_arn = ?, external_id = ?, role_session_name = ?,
      regions = ?, environment = ?, is_active = ?, updated_at = ?
     WHERE id = ?`
  ).run(
    b.client_id ?? existing.client_id,
    String(b.account_id ?? existing.account_id).trim(),
    String(b.account_name ?? existing.account_name).trim(),
    authMethod,
    String(b.iam_username ?? existing.iam_username).trim(),
    newAccessKey ? encryptSecret(newAccessKey) : existing.access_key_id_enc,
    newSecretKey ? encryptSecret(newSecretKey) : existing.secret_access_key_enc,
    newAccessKey ? maskSecret(newAccessKey, 4, 4) : existing.access_key_preview,
    authMethod === AUTH_METHODS.CENTRALIZED_IAM_USER ? (b.centralized_profile_id ?? existing.centralized_profile_id) : null,
    String(b.role_arn ?? existing.role_arn).trim(),
    String(b.external_id ?? existing.external_id).trim(),
    String(b.role_session_name ?? existing.role_session_name).trim(),
    JSON.stringify(Array.isArray(b.regions) ? b.regions : parseJsonSafe(existing.regions, ['ap-south-1'])),
    String(b.environment ?? existing.environment).trim(),
    b.is_active === undefined ? existing.is_active : b.is_active ? 1 : 0,
    now,
    existing.id
  );

  logAudit(req.user.email, 'ACCOUNT_UPDATED', 'aws_account', existing.id, `${b.account_name ?? existing.account_name}`);
  res.json({ account: formatAccountRow(db.prepare('SELECT * FROM aws_accounts WHERE id = ?').get(existing.id)) });
});

// Allows Analyst & Admin to toggle multi-region selection right from the Scan Dashboard
router.patch('/accounts/:id/regions', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  const existing = db.prepare('SELECT * FROM aws_accounts WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Account not found.' });
  const regions = Array.isArray(req.body?.regions) ? req.body.regions.filter(Boolean) : [];
  if (regions.length === 0) return res.status(400).json({ error: 'Select at least one AWS region.' });
  const now = new Date().toISOString();
  db.prepare('UPDATE aws_accounts SET regions = ?, updated_at = ? WHERE id = ?').run(JSON.stringify(regions), now, existing.id);
  logAudit(req.user.email, 'ACCOUNT_REGIONS_UPDATED', 'aws_account', existing.id, regions.join(', '));
  res.json({ account: formatAccountRow(db.prepare('SELECT * FROM aws_accounts WHERE id = ?').get(existing.id)) });
});

router.delete('/accounts/:id', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const existing = db.prepare('SELECT * FROM aws_accounts WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Account not found.' });
  db.prepare('DELETE FROM aws_accounts WHERE id = ?').run(existing.id);
  regenerateClientConsolidatedReport(existing.client_id);
  logAudit(req.user.email, 'ACCOUNT_DELETED', 'aws_account', existing.id, `${existing.account_name} (${existing.account_id})`);
  res.json({ success: true });
});

// --- Scanning & CSV Import (Non-blocking 202 Accepted to prevent 504 Gateway Timeouts) ---
router.post('/scans/run', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  try {
    const { account_ids = [], regions_override = null, mode = 'AUTO', batch_name = '', send_ack_email = true } = req.body || {};
    if (!Array.isArray(account_ids) || account_ids.length === 0) {
      return res.status(400).json({ error: 'Select at least one account to scan.' });
    }
    const result = startScanBatchAsync({
      name: batch_name || `Manual Scan (${account_ids.length} account${account_ids.length > 1 ? 's' : ''})`,
      triggerType: 'MANUAL',
      triggeredBy: req.user.email,
      targetScope: `ACCOUNTS:${account_ids.length}`,
      accountIds: account_ids,
      regionsOverride: Array.isArray(regions_override) && regions_override.length ? regions_override : null,
      preferMode: mode,
      sendAckEmail: Boolean(send_ack_email),
    });
    res.status(202).json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post('/scans/run-client/:clientId', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  try {
    const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.clientId);
    if (!client) return res.status(404).json({ error: 'Client not found.' });
    const accounts = db.prepare('SELECT id FROM aws_accounts WHERE client_id = ? AND is_active = 1').all(client.id);
    if (accounts.length === 0) return res.status(400).json({ error: 'No active accounts under this client.' });
    const result = startScanBatchAsync({
      name: `${client.name} Full Client Scan`,
      triggerType: 'MANUAL',
      triggeredBy: req.user.email,
      targetScope: `CLIENT:${client.id}`,
      accountIds: accounts.map((a) => a.id),
      preferMode: req.body?.mode || 'AUTO',
      sendAckEmail: req.body?.send_ack_email !== false,
    });
    res.status(202).json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post('/scans/run-all', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  try {
    const accounts = db.prepare('SELECT id FROM aws_accounts WHERE is_active = 1').all();
    if (accounts.length === 0) return res.status(400).json({ error: 'No active accounts configured.' });
    const result = startScanBatchAsync({
      name: 'All Clients Consolidated Scan',
      triggerType: 'MANUAL',
      triggeredBy: req.user.email,
      targetScope: 'ALL_CLIENTS',
      accountIds: accounts.map((a) => a.id),
      preferMode: req.body?.mode || 'AUTO',
      sendAckEmail: req.body?.send_ack_email !== false,
    });
    res.status(202).json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.get('/scans/batches/:id', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  const batch = db.prepare('SELECT * FROM scan_batches WHERE id = ?').get(req.params.id);
  if (!batch) return res.status(404).json({ error: 'Scan batch not found.' });
  const scans = db.prepare('SELECT * FROM scans WHERE batch_id = ? ORDER BY started_at DESC').all(batch.id);
  res.json({ batch, scans });
});

router.post('/scans/import-csv', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), upload.single('file'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Please upload a Prowler CSV file.' });
    const accountDbId = req.body.account_db_id;
    const account = db.prepare('SELECT * FROM aws_accounts WHERE id = ?').get(accountDbId);
    if (!account) return res.status(404).json({ error: 'Selected AWS account not found.' });
    const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(account.client_id);

    const parsed = parseProwlerCsv(req.file.buffer);
    const regions = parsed.regions.length > 0 ? parsed.regions : parseJsonSafe(account.regions, ['ap-south-1']);
    const ec2Inventory = await fetchEc2Inventory(account, regions, parsed.findings);

    const scan = await saveScanAndGenerateReports({
      account,
      client,
      regions,
      mode: 'CSV_IMPORT',
      findings: parsed.findings,
      triggeredBy: req.user.email,
      liveInventory: Boolean(ec2Inventory?.ok),
      ec2Inventory,
    });

    regenerateClientConsolidatedReport(client.id);
    logAudit(req.user.email, 'CSV_IMPORTED', 'scan', scan.id, `${req.file.originalname} (${parsed.findings.length} fail rows)`);
    res.json({
      scan,
      imported_failures: parsed.findings.length,
      ignored_passed: parsed.passedCount,
      detected_account_id: parsed.detectedAccountId,
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.get('/scans', requireAuth, (req, res) => {
  const scans = db
    .prepare('SELECT * FROM scans ORDER BY started_at DESC LIMIT 100')
    .all()
    .filter((s) => canAccessClient(req.user, s.client_id))
    .map((s) => {
      const client = db.prepare('SELECT name, account_mode FROM clients WHERE id = ?').get(s.client_id);
      return {
        ...s,
        client_name: client?.name || '',
        client_account_mode: client?.account_mode || 'MULTI',
        regions: parseJsonSafe(s.regions, []),
      };
    });
  const batches = db
    .prepare('SELECT * FROM scan_batches ORDER BY started_at DESC LIMIT 30')
    .all()
    .map((b) => {
      const errRow = db
        .prepare(`SELECT error_message FROM scans WHERE batch_id = ? AND error_message IS NOT NULL AND error_message != '' ORDER BY started_at DESC LIMIT 1`)
        .get(b.id);
      const startRef = b.processing_started_at || b.started_at;
      const durationSec =
        startRef && b.completed_at
          ? Math.max(0, Math.round((new Date(b.completed_at).getTime() - new Date(startRef).getTime()) / 1000))
          : null;
      return { ...b, last_error: errRow?.error_message || '', duration_seconds: durationSec };
    });
  res.json({ scans, batches, queue_status: getQueueStatus() });
});

// --- Processing Behaviour Settings & Live Queue Status ---
router.get('/settings/processing', requireAuth, (req, res) => {
  res.json({
    settings: getProcessingSettings(),
    queue_status: getQueueStatus(),
  });
});

router.put('/settings/processing', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const existing = getProcessingSettings();
  const manualMode =
    req.body?.manual_trigger_mode === 'PARALLEL'
      ? 'PARALLEL'
      : req.body?.manual_trigger_mode === 'QUEUE'
        ? 'QUEUE'
        : existing.manual_trigger_mode;
  const scheduledMode =
    req.body?.scheduled_job_mode === 'PARALLEL'
      ? 'PARALLEL'
      : req.body?.scheduled_job_mode === 'QUEUE'
        ? 'QUEUE'
        : existing.scheduled_job_mode;
  const now = new Date().toISOString();

  db.prepare(
    `UPDATE processing_settings SET manual_trigger_mode = ?, scheduled_job_mode = ?, updated_by = ?, updated_at = ? WHERE id = 1`
  ).run(manualMode, scheduledMode, req.user.email, now);

  // Immediately drain queues in case capacity increased (QUEUE -> PARALLEL)
  drainQueue('MANUAL');
  drainQueue('SCHEDULED');

  logAudit(
    req.user.email,
    'PROCESSING_SETTINGS_UPDATED',
    'processing_settings',
    '1',
    `Manual=${manualMode}, Scheduled=${scheduledMode}`
  );

  res.json({
    settings: getProcessingSettings(),
    queue_status: getQueueStatus(),
  });
});

router.get('/scans/queue', requireAuth, (req, res) => {
  res.json(getQueueStatus());
});

router.get('/scans/:id/findings', requireAuth, (req, res) => {
  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(req.params.id);
  if (!scan || !canAccessClient(req.user, scan.client_id)) {
    return res.status(404).json({ error: 'Scan not found.' });
  }
  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ?').all(scan.id);
  res.json({ scan, findings });
});

// --- Reports Hub & Downloads (available to ALL authorized users including VIEWER) ---
router.get('/reports', requireAuth, (req, res) => {
  const clients = db
    .prepare('SELECT * FROM clients ORDER BY name ASC')
    .all()
    .filter((c) => canAccessClient(req.user, c.id))
    .map((c) => {
      const accCount = db.prepare('SELECT COUNT(*) AS cnt FROM aws_accounts WHERE client_id = ?').get(c.id).cnt;
      return {
        id: c.id,
        name: c.name,
        account_mode: c.account_mode,
        account_count: accCount,
        consolidated_html_path: c.consolidated_html_path,
        consolidated_generated_at: c.consolidated_generated_at,
      };
    });

  const scanReports = db
    .prepare(`SELECT * FROM scans WHERE status = 'COMPLETED' ORDER BY completed_at DESC LIMIT 100`)
    .all()
    .filter((s) => canAccessClient(req.user, s.client_id))
    .map((s) => {
      const c = db.prepare('SELECT name FROM clients WHERE id = ?').get(s.client_id);
      return {
        id: s.id,
        client_id: s.client_id,
        client_name: c?.name || '',
        account_id: s.account_id,
        account_name: s.account_name,
        mode: s.mode,
        security_score: s.security_score,
        critical_count: s.critical_count,
        high_count: s.high_count,
        medium_count: s.medium_count,
        low_count: s.low_count,
        total_findings: s.total_findings,
        xlsx_path: s.xlsx_path,
        html_path: s.html_path,
        completed_at: s.completed_at,
      };
    });

  res.json({ client_reports: clients, scan_reports: scanReports });
});

function resolveReportFile(fileName) {
  if (!fileName) return null;
  const safeBase = path.basename(String(fileName));
  if (!safeBase || safeBase === '.' || safeBase === '..') return null;
  const baseDir = path.resolve(REPORTS_DIR);
  const full = path.resolve(baseDir, safeBase);
  if (!full.startsWith(baseDir + path.sep) || !fs.existsSync(full)) return null;
  return { full, safeBase };
}

router.get('/reports/download/scan/:scanId/xlsx', requireAuth, (req, res) => {
  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(req.params.scanId);
  if (!scan || !canAccessClient(req.user, scan.client_id)) return res.status(404).json({ error: 'Report not found.' });
  const file = resolveReportFile(scan.xlsx_path);
  if (!file) return res.status(404).json({ error: 'XLSX file missing on disk.' });
  res.download(file.full, file.safeBase);
});

router.get('/reports/download/scan/:scanId/html', requireAuth, (req, res) => {
  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(req.params.scanId);
  if (!scan || !canAccessClient(req.user, scan.client_id)) return res.status(404).json({ error: 'Report not found.' });
  const file = resolveReportFile(scan.html_path);
  if (!file) return res.status(404).json({ error: 'HTML file missing on disk.' });
  if (req.query.inline === '1') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.sendFile(file.full);
  }
  res.download(file.full, file.safeBase);
});

router.get('/reports/download/client/:clientId/consolidated', requireAuth, (req, res) => {
  let client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.clientId);
  if (!client || !canAccessClient(req.user, client.id)) return res.status(404).json({ error: 'Client report not found.' });
  const currentPath = client.consolidated_html_path || '';
  const wrongFormat =
    (client.account_mode === 'SINGLE' && currentPath.includes('Multi-Account_Security_Report')) ||
    (client.account_mode === 'MULTI' && currentPath.includes('Single-Account_Report'));
  if (wrongFormat || !currentPath) {
    regenerateClientConsolidatedReport(client.id);
    client = db.prepare('SELECT * FROM clients WHERE id = ?').get(client.id);
  }
  const file = resolveReportFile(client.consolidated_html_path);
  if (!file) return res.status(404).json({ error: 'Client HTML report not generated yet.' });
  if (req.query.inline === '1') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.sendFile(file.full);
  }
  res.download(file.full, file.safeBase);
});

// --- Schedule Management (Admin) ---
router.get('/schedules', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  const schedules = db.prepare('SELECT * FROM schedules ORDER BY created_at DESC').all().map((s) => ({
    ...s,
    regions_override: parseJsonSafe(s.regions_override, []),
    is_enabled: Boolean(s.is_enabled),
    send_ack_email: Boolean(s.send_ack_email),
  }));
  res.json({ schedules });
});

router.post('/schedules', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const { name, description = '', scope_type = 'ALL_CLIENTS', target_id = '', frequency = 'WEEKLY', cron_expression, regions_override = [], is_enabled = true, send_ack_email = true } = req.body || {};
  if (!name || !cron_expression || !cron.validate(String(cron_expression).trim())) {
    return res.status(400).json({ error: 'Schedule Name and a valid 5-field cron expression are mandatory.' });
  }
  const id = safeId('sch');
  const now = new Date().toISOString();
  const expr = String(cron_expression).trim();
  const nextRun = getNextRunPreview(expr);
  db.prepare(
    `INSERT INTO schedules (id, name, description, scope_type, target_id, frequency, cron_expression, regions_override, is_enabled, send_ack_email, next_run_at, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    String(name).trim(),
    String(description).trim(),
    scope_type,
    String(target_id || '').trim(),
    frequency,
    expr,
    JSON.stringify(Array.isArray(regions_override) ? regions_override : []),
    is_enabled ? 1 : 0,
    send_ack_email ? 1 : 0,
    nextRun,
    req.user.email,
    now,
    now
  );
  const created = db.prepare('SELECT * FROM schedules WHERE id = ?').get(id);
  registerScheduleTask(created);
  logAudit(req.user.email, 'SCHEDULE_CREATED', 'schedule', id, `${name} (${expr})`);
  res.status(201).json({
    schedule: {
      ...created,
      regions_override: parseJsonSafe(created.regions_override, []),
      is_enabled: Boolean(created.is_enabled),
      send_ack_email: Boolean(created.send_ack_email),
    },
  });
});

router.put('/schedules/:id', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const existing = db.prepare('SELECT * FROM schedules WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Schedule not found.' });
  const b = req.body || {};
  const expr = b.cron_expression !== undefined ? String(b.cron_expression).trim() : existing.cron_expression;
  if (!cron.validate(expr)) return res.status(400).json({ error: 'Invalid cron expression.' });
  const now = new Date().toISOString();
  db.prepare(
    `UPDATE schedules SET name = ?, description = ?, scope_type = ?, target_id = ?, frequency = ?, cron_expression = ?, regions_override = ?, is_enabled = ?, send_ack_email = ?, next_run_at = ?, updated_at = ? WHERE id = ?`
  ).run(
    b.name ?? existing.name,
    b.description ?? existing.description,
    b.scope_type ?? existing.scope_type,
    b.target_id ?? existing.target_id,
    b.frequency ?? existing.frequency,
    expr,
    JSON.stringify(Array.isArray(b.regions_override) ? b.regions_override : parseJsonSafe(existing.regions_override, [])),
    b.is_enabled === undefined ? existing.is_enabled : b.is_enabled ? 1 : 0,
    b.send_ack_email === undefined ? existing.send_ack_email : b.send_ack_email ? 1 : 0,
    getNextRunPreview(expr),
    now,
    existing.id
  );
  const updated = db.prepare('SELECT * FROM schedules WHERE id = ?').get(existing.id);
  registerScheduleTask(updated);
  logAudit(req.user.email, 'SCHEDULE_UPDATED', 'schedule', existing.id, updated.name);
  res.json({
    schedule: {
      ...updated,
      regions_override: parseJsonSafe(updated.regions_override, []),
      is_enabled: Boolean(updated.is_enabled),
      send_ack_email: Boolean(updated.send_ack_email),
    },
  });
});

router.post('/schedules/:id/run-now', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  try {
    const result = triggerScheduleNow(req.params.id, req.user.email);
    res.status(202).json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// --- Report History Dashboard & Comparison (Admin & Security Analyst only) ---
router.get('/reports/history', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  const { client_id = 'ALL', account_db_id = 'ALL', trigger_type = 'ALL', status = 'ALL' } = req.query;

  const clients = db.prepare('SELECT id, name, account_mode FROM clients ORDER BY name ASC').all();
  const clientMap = new Map(clients.map((c) => [c.id, c]));
  const accounts = db.prepare('SELECT id, client_id, account_id, account_name FROM aws_accounts ORDER BY account_name ASC').all();
  const batchMap = new Map(
    db.prepare('SELECT id, trigger_type, name, queued_at, processing_started_at, completed_at FROM scan_batches').all().map((b) => [b.id, b])
  );

  const rawScans = db.prepare('SELECT * FROM scans ORDER BY started_at DESC LIMIT 500').all();
  const enrichedScans = rawScans.map((s) => {
    const client = clientMap.get(s.client_id);
    const batch = s.batch_id ? batchMap.get(s.batch_id) : null;
    const effectiveTrigger = batch?.trigger_type || (s.mode === 'CSV_IMPORT' ? 'CSV_IMPORT' : 'MANUAL');
    const startMs = s.started_at ? new Date(s.started_at).getTime() : NaN;
    const endMs = s.completed_at ? new Date(s.completed_at).getTime() : NaN;
    const durationSec = Number.isFinite(startMs) && Number.isFinite(endMs) ? Math.max(0, Math.round((endMs - startMs) / 1000)) : null;

    return {
      id: s.id,
      batch_id: s.batch_id,
      batch_name: batch?.name || '',
      client_id: s.client_id,
      client_name: client?.name || '',
      client_account_mode: client?.account_mode || 'MULTI',
      account_db_id: s.account_db_id,
      account_id: s.account_id,
      account_name: s.account_name,
      trigger_type: effectiveTrigger,
      mode: s.mode,
      status: s.status,
      security_score: s.security_score,
      total_findings: s.total_findings,
      critical_count: s.critical_count,
      high_count: s.high_count,
      medium_count: s.medium_count,
      low_count: s.low_count,
      error_message: s.error_message || '',
      triggered_by: s.triggered_by || 'system',
      started_at: s.started_at,
      completed_at: s.completed_at,
      duration_seconds: durationSec,
      xlsx_path: s.xlsx_path,
      html_path: s.html_path,
    };
  });

  // Per-client report totals summary
  const clientSummary = clients.map((c) => {
    const cScans = enrichedScans.filter((s) => s.client_id === c.id);
    const cCompleted = cScans.filter((s) => s.status === 'COMPLETED');
    const cAccounts = accounts.filter((a) => a.client_id === c.id);
    return {
      client_id: c.id,
      client_name: c.name,
      account_mode: c.account_mode,
      account_count: cAccounts.length,
      total_reports: cScans.length,
      completed_reports: cCompleted.length,
      failed_reports: cScans.filter((s) => s.status === 'FAILED').length,
      last_report_at: cScans[0]?.completed_at || cScans[0]?.started_at || null,
    };
  });

  const filtered = enrichedScans.filter((s) => {
    if (client_id !== 'ALL' && s.client_id !== client_id) return false;
    if (account_db_id !== 'ALL' && s.account_db_id !== account_db_id) return false;
    if (trigger_type !== 'ALL' && s.trigger_type !== trigger_type) return false;
    if (status !== 'ALL' && s.status !== status) return false;
    return true;
  });

  res.json({
    client_summary: clientSummary,
    clients,
    accounts,
    reports: filtered,
  });
});

router.get('/reports/history/compare', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  const { scan_id, previous_scan_id = '' } = req.query;
  if (!scan_id) return res.status(400).json({ error: 'scan_id is required.' });

  const currentScan = db.prepare('SELECT * FROM scans WHERE id = ?').get(String(scan_id));
  if (!currentScan || currentScan.status !== 'COMPLETED') {
    return res.status(404).json({ error: 'Completed report not found.' });
  }

  // Chronological list of completed scans for this exact AWS account (oldest -> newest)
  const accountScansAsc = db
    .prepare(`SELECT id, started_at, completed_at, mode, total_findings, critical_count, high_count, medium_count, low_count, security_score FROM scans WHERE account_db_id = ? AND status = 'COMPLETED' ORDER BY COALESCE(completed_at, started_at) ASC, id ASC`)
    .all(currentScan.account_db_id);

  const curIdx = accountScansAsc.findIndex((s) => s.id === currentScan.id);
  let prevScan = null;
  if (previous_scan_id) {
    prevScan = accountScansAsc.find((s) => s.id === String(previous_scan_id) && s.id !== currentScan.id) || null;
  } else if (curIdx > 0) {
    prevScan = accountScansAsc[curIdx - 1];
  }

  const loadFindingMap = (scanId) => {
    const rows = db
      .prepare(`SELECT service_name, check_title, severity, resource_uid, resource_name, region FROM findings WHERE scan_id = ? AND UPPER(TRIM(status)) = 'FAIL'`)
      .all(scanId);
    const map = new Map();
    for (const r of rows) {
      const k = makeFindingKey(r);
      if (!map.has(k)) map.set(k, { ...r, finding_key: k });
    }
    return map;
  };

  const currentMap = loadFindingMap(currentScan.id);
  const prevMap = prevScan ? loadFindingMap(prevScan.id) : new Map();

  // Compute exact diff
  const newFindings = [];
  const unchangedFindings = [];
  const resolvedFindings = [];

  for (const [k, f] of currentMap.entries()) {
    if (prevScan && prevMap.has(k)) {
      unchangedFindings.push({ ...f, diff_status: 'UNCHANGED' });
    } else {
      newFindings.push({ ...f, diff_status: 'NEW' });
    }
  }

  // Trace each resolved finding chronologically to identify the report where it was FIRST marked resolved
  const resolvedKeys = [];
  for (const [k, f] of prevMap.entries()) {
    if (!currentMap.has(k)) {
      resolvedKeys.push({ key: k, finding: f });
    }
  }

  if (resolvedKeys.length > 0 && accountScansAsc.length > 0) {
    const prevIdx = prevScan ? accountScansAsc.findIndex((s) => s.id === prevScan.id) : 0;
    const scanKeySets = new Map();
    const startIdx = Math.max(0, prevIdx + 1);
    const endIdx = curIdx >= 0 ? curIdx : accountScansAsc.length - 1;
    for (let i = startIdx; i <= endIdx; i++) {
      const sc = accountScansAsc[i];
      const fMap = sc.id === currentScan.id ? currentMap : loadFindingMap(sc.id);
      scanKeySets.set(sc.id, new Set(fMap.keys()));
    }

    for (const { key, finding } of resolvedKeys) {
      let firstResolvedScan = currentScan;
      for (let i = startIdx; i <= endIdx; i++) {
        const sc = accountScansAsc[i];
        const keySet = scanKeySets.get(sc.id);
        if (keySet && !keySet.has(key)) {
          firstResolvedScan = sc;
          break;
        }
      }
      resolvedFindings.push({
        ...finding,
        diff_status: 'RESOLVED',
        first_resolved_scan_id: firstResolvedScan.id,
        first_resolved_at: firstResolvedScan.completed_at || firstResolvedScan.started_at,
      });
    }
  }

  const sevRank = { CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4 };
  const sortFn = (a, b) => (sevRank[a.severity] || 9) - (sevRank[b.severity] || 9) || String(a.service_name).localeCompare(String(b.service_name));
  newFindings.sort(sortFn);
  unchangedFindings.sort(sortFn);
  resolvedFindings.sort(sortFn);

  const client = db.prepare('SELECT id, name FROM clients WHERE id = ?').get(currentScan.client_id);

  res.json({
    client_name: client?.name || '',
    account_id: currentScan.account_id,
    account_name: currentScan.account_name,
    current_scan: currentScan,
    previous_scan: prevScan,
    available_baselines: accountScansAsc
      .filter((s) => s.id !== currentScan.id)
      .slice()
      .reverse(),
    summary: {
      new_count: newFindings.length,
      unchanged_count: unchangedFindings.length,
      resolved_count: resolvedFindings.length,
      current_total: currentMap.size,
      previous_total: prevMap.size,
      net_delta: currentMap.size - prevMap.size,
    },
    chart_data: [
      { name: 'New', count: newFindings.length, color: '#ef4444' },
      { name: 'Unchanged', count: unchangedFindings.length, color: '#64748b' },
      { name: 'Resolved', count: resolvedFindings.length, color: '#10b981' },
    ],
    new_findings: newFindings,
    unchanged_findings: unchangedFindings,
    resolved_findings: resolvedFindings,
  });
});

router.delete('/schedules/:id', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  unregisterScheduleTask(req.params.id);
  db.prepare('DELETE FROM schedules WHERE id = ?').run(req.params.id);
  logAudit(req.user.email, 'SCHEDULE_DELETED', 'schedule', req.params.id, '');
  res.json({ success: true });
});

// --- Admin Notification / Email Settings ---
router.get('/admin/notifications', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  res.json({ settings: getNotificationSettings(false) });
});

router.put('/admin/notifications', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const b = req.body || {};
  const existing = db.prepare('SELECT * FROM notification_settings WHERE id = 1').get();
  const now = new Date().toISOString();
  const newPassEnc = b.smtp_pass ? encryptSecret(String(b.smtp_pass)) : existing?.smtp_pass_enc || '';
  db.prepare(
    `UPDATE notification_settings SET
      admin_emails = ?, auto_ack_on_batch_complete = ?, auto_ack_on_schedule_complete = ?,
      smtp_enabled = ?, smtp_host = ?, smtp_port = ?, smtp_secure = ?,
      smtp_user = ?, smtp_pass_enc = ?, from_address = ?, updated_at = ?
     WHERE id = 1`
  ).run(
    String(b.admin_emails ?? existing.admin_emails).trim(),
    b.auto_ack_on_batch_complete ? 1 : 0,
    b.auto_ack_on_schedule_complete ? 1 : 0,
    b.smtp_enabled ? 1 : 0,
    String(b.smtp_host ?? existing.smtp_host).trim(),
    Number(b.smtp_port ?? existing.smtp_port) || 587,
    b.smtp_secure ? 1 : 0,
    String(b.smtp_user ?? existing.smtp_user).trim(),
    newPassEnc,
    String(b.from_address ?? existing.from_address).trim(),
    now
  );
  logAudit(req.user.email, 'NOTIFICATION_SETTINGS_UPDATED', 'notification_settings', '1', b.admin_emails || '');
  res.json({ settings: getNotificationSettings(false) });
});

router.post('/admin/notifications/test', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const result = await sendEmailNotification({
    subject: '[Shellkode Security Audit] Test Acknowledgement Email',
    textBody: `This is a test acknowledgement email triggered by ${req.user.email} at ${new Date().toISOString()}.`,
    htmlBody: `<div style="font-family:Segoe UI,Arial,sans-serif;padding:20px;border:1px solid #e2e8f0;border-radius:8px;"><h3>Shellkode Security Audit — Test Acknowledgement</h3><p>Triggered by <strong>${escapeHtml(req.user.email)}</strong> at ${escapeHtml(new Date().toISOString())}.</p><p>Admin report completion acknowledgements will be delivered to this address.</p></div>`,
    recipientsOverride: req.body?.recipients || null,
  });
  res.json(result);
});

router.get('/admin/email-logs', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const logs = db.prepare('SELECT * FROM email_logs ORDER BY sent_at DESC LIMIT 50').all();
  res.json({ logs });
});

// --- Admin Users & Role Assignment ---
router.get('/admin/users', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const users = db
    .prepare('SELECT id, name, email, role, assigned_client_ids, is_active, session_timeout_minutes, created_at, last_login_at FROM users ORDER BY created_at DESC')
    .all()
    .map((u) => ({
      ...u,
      session_timeout_minutes: Number(u.session_timeout_minutes) || 60,
      assigned_client_ids: parseJsonSafe(u.assigned_client_ids, []),
      is_active: Boolean(u.is_active),
    }));
  res.json({ users });
});

router.post('/admin/users', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const { name, email, password, role = ROLES.VIEWER, assigned_client_ids = [], session_timeout_minutes = 60 } = req.body || {};
  if (!name || !email || !password) {
    return res.status(400).json({ error: 'Name, Email, and Password are mandatory.' });
  }
  if (!Object.values(ROLES).includes(role)) {
    return res.status(400).json({ error: 'Role must be ADMIN, ANALYST, or VIEWER.' });
  }
  if (String(password).length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  }
  const timeoutMinutes = Math.round(Number(session_timeout_minutes));
  if (!Number.isFinite(timeoutMinutes) || timeoutMinutes < 1 || timeoutMinutes > 10080) {
    return res.status(400).json({ error: 'Session expiry must be between 1 and 10080 minutes (7 days).' });
  }
  const id = safeId('usr');
  const now = new Date().toISOString();
  try {
    db.prepare(
      `INSERT INTO users (id, name, email, password_hash, role, assigned_client_ids, is_active, session_timeout_minutes, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`
    ).run(
      id,
      String(name).trim(),
      String(email).trim().toLowerCase(),
      hashPassword(password),
      role,
      JSON.stringify(Array.isArray(assigned_client_ids) ? assigned_client_ids : []),
      timeoutMinutes,
      now
    );
    logAudit(req.user.email, 'USER_CREATED', 'user', id, `${email} (${role}, session: ${timeoutMinutes}m)`);
    const created = db.prepare('SELECT id, name, email, role, assigned_client_ids, is_active, session_timeout_minutes, created_at FROM users WHERE id = ?').get(id);
    res.status(201).json({
      user: { ...created, session_timeout_minutes: Number(created.session_timeout_minutes) || 60, assigned_client_ids: parseJsonSafe(created.assigned_client_ids, []), is_active: Boolean(created.is_active) },
    });
  } catch (err) {
    res.status(400).json({ error: err.message.includes('UNIQUE') ? 'User email already exists.' : err.message });
  }
});

router.put('/admin/users/:id', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'User not found.' });
  const b = req.body || {};
  const nextName = b.name !== undefined ? String(b.name).trim() : existing.name;
  const nextEmail = b.email !== undefined ? String(b.email).trim().toLowerCase() : existing.email;
  if (!nextName) return res.status(400).json({ error: 'Full Name is required.' });
  if (!nextEmail || !nextEmail.includes('@')) return res.status(400).json({ error: 'A valid Email Address is required.' });

  const role = b.role && Object.values(ROLES).includes(b.role) ? b.role : existing.role;
  const nextActive = b.is_active === undefined ? existing.is_active : b.is_active ? 1 : 0;

  if (existing.id === req.user.id && !nextActive) {
    return res.status(400).json({ error: 'You cannot deactivate your own active admin account.' });
  }
  if (existing.id === req.user.id && role !== ROLES.ADMIN) {
    return res.status(400).json({ error: 'You cannot remove Admin role from your own active account.' });
  }

  let timeoutMinutes = Number(existing.session_timeout_minutes) || 60;
  if (b.session_timeout_minutes !== undefined) {
    const parsed = Math.round(Number(b.session_timeout_minutes));
    if (!Number.isFinite(parsed) || parsed < 1 || parsed > 10080) {
      return res.status(400).json({ error: 'Session expiry must be between 1 and 10080 minutes (7 days).' });
    }
    timeoutMinutes = parsed;
  }

  let passHash = existing.password_hash;
  let bumpTokenVersion = nextActive === 0 && existing.is_active === 1;
  if (b.password !== undefined && String(b.password) !== '') {
    const pwErr = validatePassword(b.password, b.confirm_password);
    if (pwErr) return res.status(400).json({ error: pwErr });
    passHash = hashPassword(b.password);
    bumpTokenVersion = true;
  }

  const nextTokenVersion = bumpTokenVersion ? (Number(existing.token_version) || 1) + 1 : (Number(existing.token_version) || 1);

  try {
    db.prepare(
      `UPDATE users SET name = ?, email = ?, role = ?, assigned_client_ids = ?, is_active = ?, password_hash = ?, session_timeout_minutes = ?, token_version = ? WHERE id = ?`
    ).run(
      nextName,
      nextEmail,
      role,
      JSON.stringify(Array.isArray(b.assigned_client_ids) ? b.assigned_client_ids : parseJsonSafe(existing.assigned_client_ids, [])),
      nextActive,
      passHash,
      timeoutMinutes,
      nextTokenVersion,
      existing.id
    );
  } catch (err) {
    return res.status(400).json({ error: err.message.includes('UNIQUE') ? 'User email already exists.' : err.message });
  }

  logAudit(req.user.email, 'USER_UPDATED', 'user', existing.id, `${nextEmail} -> ${role} (active: ${Boolean(nextActive)}, session: ${timeoutMinutes}m)`);
  const updated = db.prepare('SELECT id, name, email, role, assigned_client_ids, is_active, session_timeout_minutes, created_at, last_login_at FROM users WHERE id = ?').get(existing.id);
  res.json({
    user: { ...updated, session_timeout_minutes: Number(updated.session_timeout_minutes) || 60, assigned_client_ids: parseJsonSafe(updated.assigned_client_ids, []), is_active: Boolean(updated.is_active) },
  });
});

// Direct Admin Password Change (revokes existing sessions immediately)
router.post('/admin/users/:id/change-password', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'User not found.' });

  const { password, confirm_password } = req.body || {};
  const pwErr = validatePassword(password, confirm_password);
  if (pwErr) return res.status(400).json({ error: pwErr });

  const nowIso = new Date().toISOString();
  db.exec('BEGIN');
  try {
    db.prepare(`UPDATE users SET password_hash = ?, token_version = COALESCE(token_version, 1) + 1 WHERE id = ?`).run(
      hashPassword(password),
      existing.id
    );
    db.prepare(`UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL`).run(nowIso, existing.id);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  logAudit(req.user.email, 'ADMIN_CHANGED_USER_PASSWORD', 'user', existing.id, `Password updated directly for ${existing.email}; sessions revoked`);
  res.json({
    success: true,
    is_self: req.user.id === existing.id,
    message: `Password updated for ${existing.email}. Existing sessions have been revoked.`,
  });
});

// Admin-Initiated Password Reset Email (single-use expiring link)
router.post('/admin/users/:id/send-reset', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'User not found.' });
  if (!existing.is_active) {
    return res.status(400).json({ error: 'Cannot send a password reset link to a deactivated user. Reactivate the account first.' });
  }

  const { mailResult, expiresAt } = await issueAndEmailPasswordReset({
    user: existing,
    requestedBy: req.user.email,
    req,
  });

  if (mailResult.status === 'FAILED') {
    return res.status(502).json({
      error: `Failed to send reset email: ${mailResult.details || 'SMTP delivery error'}. Check Admin Email Ack settings.`,
    });
  }

  res.json({
    success: true,
    delivery_status: mailResult.status,
    expires_at: expiresAt,
    message:
      mailResult.status === 'SIMULATED'
        ? `Password reset link generated for ${existing.email} (SMTP is off — link logged in Admin Email Ack Delivery Log). Expires in ${RESET_TOKEN_TTL_MINUTES} minutes.`
        : `Password reset email sent to ${existing.email}. Link expires in ${RESET_TOKEN_TTL_MINUTES} minutes.`,
  });
});

router.delete('/admin/users/:id', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  if (req.params.id === req.user.id) {
    return res.status(400).json({ error: 'You cannot delete your own active admin account.' });
  }
  db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
  logAudit(req.user.email, 'USER_DELETED', 'user', req.params.id, '');
  res.json({ success: true });
});

router.get('/admin/audit-logs', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100').all();
  res.json({ logs });
});

// --- Vulnerability Remediation Tracker ---
router.get('/remediation/findings', requireAuth, (req, res) => {
  const { account_db_id, client_id, status = 'ALL', severity = 'ALL', search = '' } = req.query;

  let accounts = db.prepare('SELECT * FROM aws_accounts WHERE is_active = 1 ORDER BY account_name ASC').all();
  accounts = accounts.filter((a) => canAccessClient(req.user, a.client_id));
  if (client_id && client_id !== 'ALL') accounts = accounts.filter((a) => a.client_id === client_id);
  if (account_db_id && account_db_id !== 'ALL') accounts = accounts.filter((a) => a.id === account_db_id);

  const items = [];
  const counts = {
    ALL: 0,
    OPEN: 0,
    IN_PROGRESS: 0,
    FIXED_PENDING_VERIFICATION: 0,
    VERIFIED_FIXED: 0,
    STILL_FAILING: 0,
    CLOSED: 0,
  };

  for (const acc of accounts) {
    const client = db.prepare('SELECT name FROM clients WHERE id = ?').get(acc.client_id);
    const trackedRows = db.prepare('SELECT * FROM finding_remediation WHERE account_db_id = ?').all(acc.id);
    const trackedMap = new Map(trackedRows.map((r) => [r.finding_key, r]));
    const seenKeys = new Set();

    let latestScan = acc.last_scan_id
      ? db.prepare('SELECT id, completed_at, mode FROM scans WHERE id = ?').get(acc.last_scan_id)
      : null;
    if (!latestScan) {
      latestScan = db
        .prepare(`SELECT id, completed_at, mode FROM scans WHERE account_db_id = ? AND status = 'COMPLETED' ORDER BY completed_at DESC LIMIT 1`)
        .get(acc.id);
    }

    if (latestScan) {
      const scanFindings = db
        .prepare(`SELECT service_name, check_title, severity, resource_uid, resource_name, region FROM findings WHERE scan_id = ? AND UPPER(TRIM(status)) = 'FAIL'`)
        .all(latestScan.id);
      for (const f of scanFindings) {
        const key = makeFindingKey(f);
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);
        const tr = trackedMap.get(key);
        const st = tr ? tr.status : 'OPEN';
        counts.ALL++;
        counts[st] = (counts[st] || 0) + 1;
        items.push({
          finding_key: key,
          client_id: acc.client_id,
          client_name: client?.name || '',
          account_db_id: acc.id,
          account_id: acc.account_id,
          account_name: acc.account_name,
          service_name: f.service_name,
          check_title: f.check_title,
          severity: f.severity,
          resource_uid: f.resource_uid,
          resource_name: f.resource_name,
          region: f.region,
          status: st,
          analyst_note: tr?.analyst_note || '',
          updated_by: tr?.updated_by || '',
          updated_at: tr?.updated_at || null,
          last_verified_scan_id: tr?.last_verified_scan_id || null,
          last_verified_at: tr?.last_verified_at || null,
          in_latest_scan: true,
        });
      }
    }

    // Include tracked findings no longer failing in the latest scan (e.g., VERIFIED_FIXED / CLOSED)
    for (const tr of trackedRows) {
      if (seenKeys.has(tr.finding_key)) continue;
      counts.ALL++;
      counts[tr.status] = (counts[tr.status] || 0) + 1;
      items.push({
        finding_key: tr.finding_key,
        client_id: acc.client_id,
        client_name: client?.name || '',
        account_db_id: acc.id,
        account_id: acc.account_id,
        account_name: acc.account_name,
        service_name: tr.service_name,
        check_title: tr.check_title,
        severity: tr.severity,
        resource_uid: tr.resource_uid,
        resource_name: tr.resource_name,
        region: tr.region,
        risk: '',
        remediation_text: '',
        status: tr.status,
        analyst_note: tr.analyst_note || '',
        updated_by: tr.updated_by || '',
        updated_at: tr.updated_at || null,
        last_verified_scan_id: tr.last_verified_scan_id || null,
        last_verified_at: tr.last_verified_at || null,
        in_latest_scan: false,
      });
    }
  }

  const sevRank = { CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4 };
  const q = String(search || '').trim().toLowerCase();
  const filtered = items
    .filter((x) => {
      if (status !== 'ALL' && x.status !== status) return false;
      if (severity !== 'ALL' && x.severity !== severity) return false;
      if (!q) return true;
      return (
        x.check_title.toLowerCase().includes(q) ||
        x.service_name.toLowerCase().includes(q) ||
        x.resource_uid.toLowerCase().includes(q) ||
        x.resource_name.toLowerCase().includes(q) ||
        x.account_name.toLowerCase().includes(q) ||
        x.client_name.toLowerCase().includes(q)
      );
    })
    .sort((a, b) => (sevRank[a.severity] || 9) - (sevRank[b.severity] || 9) || a.service_name.localeCompare(b.service_name));

  res.json({ items: filtered, counts });
});

router.patch('/remediation/mark', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  const { items = [], status, analyst_note = '' } = req.body || {};
  const allowed = ['OPEN', 'IN_PROGRESS', 'FIXED_PENDING_VERIFICATION', 'CLOSED'];
  if (!allowed.includes(status)) {
    return res.status(400).json({ error: `Status must be one of: ${allowed.join(', ')}` });
  }
  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'Select at least one vulnerability to update.' });
  }

  const now = new Date().toISOString();
  const upsert = db.prepare(`
    INSERT INTO finding_remediation (
      client_id, account_db_id, finding_key, service_name, check_title, severity,
      resource_uid, resource_name, region, status, analyst_note, updated_by, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(account_db_id, finding_key) DO UPDATE SET
      status = excluded.status,
      analyst_note = CASE WHEN excluded.analyst_note != '' THEN excluded.analyst_note ELSE finding_remediation.analyst_note END,
      updated_by = excluded.updated_by,
      updated_at = excluded.updated_at
  `);

  let updatedCount = 0;
  for (const item of items) {
    const acc = db.prepare('SELECT id, client_id FROM aws_accounts WHERE id = ?').get(item.account_db_id);
    if (!acc) continue;
    const key = item.finding_key || makeFindingKey(item);
    upsert.run(
      acc.client_id,
      acc.id,
      key,
      String(item.service_name || 'other').toLowerCase(),
      String(item.check_title || ''),
      String(item.severity || 'LOW').toUpperCase(),
      String(item.resource_uid || ''),
      String(item.resource_name || ''),
      String(item.region || 'global'),
      status,
      String(analyst_note || '').trim(),
      req.user.email,
      now
    );
    updatedCount++;
  }

  logAudit(req.user.email, 'REMEDIATION_MARKED', 'finding_remediation', '', `${updatedCount} finding(s) -> ${status}`);
  res.json({ updated: updatedCount, status });
});

// --- Re-Scan Validation Requests (Security Analyst -> Admin -> Auto-Validate -> Analyst) ---
router.get('/validation-requests', requireAuth, (req, res) => {
  let rows = db.prepare('SELECT * FROM validation_requests ORDER BY created_at DESC LIMIT 100').all();
  if (req.user.role === ROLES.VIEWER) {
    rows = rows.filter((r) => canAccessClient(req.user, r.client_id));
  }
  const requests = rows.map((r) => {
    const client = db.prepare('SELECT name FROM clients WHERE id = ?').get(r.client_id);
    return {
      ...r,
      client_name: client?.name || '',
      finding_keys: parseJsonSafe(r.finding_keys, []),
      validation_results: parseJsonSafe(r.validation_results, []),
    };
  });
  res.json({ requests });
});

router.post('/validation-requests', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  const { account_db_id, finding_keys = [], analyst_note = '' } = req.body || {};
  const account = db.prepare('SELECT * FROM aws_accounts WHERE id = ?').get(account_db_id);
  if (!account) return res.status(404).json({ error: 'Account not found.' });
  const client = db.prepare('SELECT name FROM clients WHERE id = ?').get(account.client_id);

  let keysToVerify = Array.isArray(finding_keys) ? finding_keys.filter(Boolean) : [];
  if (keysToVerify.length === 0) {
    keysToVerify = db
      .prepare(`SELECT finding_key FROM finding_remediation WHERE account_db_id = ? AND status = 'FIXED_PENDING_VERIFICATION'`)
      .all(account.id)
      .map((r) => r.finding_key);
  }
  if (keysToVerify.length === 0) {
    return res.status(400).json({ error: 'Mark at least one vulnerability as "Fixed — Pending Verification" before raising a request.' });
  }

  const id = safeId('vreq');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO validation_requests (
      id, client_id, account_db_id, account_id, account_name,
      requested_by_user_id, requested_by_email, requested_by_name,
      analyst_note, finding_keys, status, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)`
  ).run(
    id,
    account.client_id,
    account.id,
    account.account_id,
    account.account_name,
    req.user.id,
    req.user.email,
    req.user.name,
    String(analyst_note || '').trim(),
    JSON.stringify(keysToVerify),
    now
  );

  // Notify Admin role in-app
  createNotification({
    targetRole: ROLES.ADMIN,
    title: `Re-Scan Validation Request: ${account.account_name}`,
    message: `${req.user.name} marked ${keysToVerify.length} vulnerability item(s) as fixed in ${client?.name || ''} (${account.account_id}) and requested a verification rerun.`,
    type: 'VALIDATION_REQUEST',
    entityType: 'validation_request',
    entityId: id,
  });

  logAudit(req.user.email, 'VALIDATION_REQUEST_CREATED', 'validation_request', id, `${account.account_name} (${keysToVerify.length} items)`);
  const created = db.prepare('SELECT * FROM validation_requests WHERE id = ?').get(id);
  res.status(201).json({
    request: {
      ...created,
      client_name: client?.name || '',
      finding_keys: keysToVerify,
      validation_results: [],
    },
  });
});

router.post('/validation-requests/:id/rerun', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const vr = db.prepare('SELECT * FROM validation_requests WHERE id = ?').get(req.params.id);
  if (!vr) return res.status(404).json({ error: 'Validation request not found.' });
  const mode = req.body?.mode || 'AUTO';
  const adminNote = String(req.body?.admin_note || '').trim();
  const findingKeys = parseJsonSafe(vr.finding_keys, []);
  const adminEmail = req.user.email;

  db.prepare(`UPDATE validation_requests SET status = 'RUNNING', reviewed_by = ?, admin_note = ? WHERE id = ?`).run(
    adminEmail,
    adminNote,
    vr.id
  );

  try {
    const started = startScanBatchAsync({
      name: `[Validation Rerun] ${vr.account_name} (${vr.account_id})`,
      triggerType: 'MANUAL',
      triggeredBy: adminEmail,
      targetScope: `VALIDATION:${vr.id}`,
      accountIds: [vr.account_db_id],
      preferMode: mode,
      sendAckEmail: false,
      onComplete: async ({ scans, lastError }) => {
        const newScan = scans[0];
        const now = new Date().toISOString();
        if (!newScan) {
          db.prepare(`UPDATE validation_requests SET status = 'PENDING', admin_note = ? WHERE id = ?`).run(
            `Rerun failed: ${lastError || 'Scan failed to complete.'}`,
            vr.id
          );
          createNotification({
            userId: vr.requested_by_user_id,
            targetRole: ROLES.ADMIN,
            title: `Validation Rerun Failed: ${vr.account_name}`,
            message: `Error: ${lastError || 'Scan failed to produce results. Check Scan Batch Log.'}`,
            type: 'VALIDATION_REJECTED',
            entityType: 'validation_request',
            entityId: vr.id,
          });
          return;
        }

        const newFindings = db.prepare(`SELECT * FROM findings WHERE scan_id = ? AND status = 'FAIL'`).all(newScan.id);
        const failingKeySet = new Set(newFindings.map((f) => makeFindingKey(f)));

        const validationResults = [];
        let verifiedFixedCount = 0;
        let stillFailingCount = 0;

        for (const fk of findingKeys) {
          const tr = db.prepare('SELECT * FROM finding_remediation WHERE account_db_id = ? AND finding_key = ?').get(vr.account_db_id, fk);
          const isStillFailing = failingKeySet.has(fk);
          const outcome = isStillFailing ? 'STILL_FAILING' : 'VERIFIED_FIXED';
          if (isStillFailing) stillFailingCount++;
          else verifiedFixedCount++;

          db.prepare(
            `UPDATE finding_remediation SET status = ?, last_verified_scan_id = ?, last_verified_at = ?, updated_at = ?
             WHERE account_db_id = ? AND finding_key = ?`
          ).run(outcome, newScan.id, now, now, vr.account_db_id, fk);

          validationResults.push({
            finding_key: fk,
            service_name: tr?.service_name || fk.split('::')[0] || '',
            check_title: tr?.check_title || fk.split('::')[1] || '',
            severity: tr?.severity || 'MEDIUM',
            resource_uid: tr?.resource_uid || fk.split('::')[2] || '',
            region: tr?.region || fk.split('::')[3] || '',
            result: outcome,
          });
        }

        db.prepare(
          `UPDATE validation_requests SET
            status = 'COMPLETED', rerun_scan_id = ?, verified_fixed_count = ?, still_failing_count = ?,
            validation_results = ?, completed_at = ?
           WHERE id = ?`
        ).run(newScan.id, verifiedFixedCount, stillFailingCount, JSON.stringify(validationResults), now, vr.id);

        createNotification({
          userId: vr.requested_by_user_id,
          targetRole: ROLES.ANALYST,
          title: `Validation Completed: ${vr.account_name}`,
          message: `Admin reran the scan (${newScan.mode}). Results: ${verifiedFixedCount} Verified Fixed · ${stillFailingCount} Still Failing. Ready for your validation.`,
          type: 'VALIDATION_COMPLETED',
          entityType: 'validation_request',
          entityId: vr.id,
        });

        await sendEmailNotification({
          subject: `[Shellkode Security Audit] Validation Rerun Completed — ${vr.account_name} (${verifiedFixedCount} Fixed, ${stillFailingCount} Still Failing)`,
          recipientsOverride: vr.requested_by_email,
          textBody: [
            `Hello ${vr.requested_by_name},`,
            `Admin (${adminEmail}) has completed the requested re-scan on ${vr.account_name} (${vr.account_id}) [mode: ${newScan.mode}].`,
            `Verified Fixed: ${verifiedFixedCount}`,
            `Still Failing: ${stillFailingCount}`,
            adminNote ? `Admin Note: ${adminNote}` : '',
            `Please open Shellkode Security Audit -> Remediation Tracker to validate the results.`,
          ].filter(Boolean).join('\n'),
          htmlBody: `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px;margin:0 auto;">
            <div style="background:#0f172a;color:#fff;padding:18px 22px;border-radius:10px 10px 0 0;">
              <h3 style="margin:0;">Validation Rerun Completed — ${escapeHtml(vr.account_name)}</h3>
              <p style="margin:4px 0 0;font-size:12px;color:#cbd5e1;">AWS Account: ${escapeHtml(vr.account_id)} · Mode: ${escapeHtml(newScan.mode)} · Reviewed by: ${escapeHtml(adminEmail)}</p>
            </div>
            <div style="border:1px solid #e2e8f0;border-top:none;padding:18px 22px;border-radius:0 0 10px 10px;background:#fff;">
              <p><strong>Verified Fixed:</strong> <span style="color:#16a34a;">${escapeHtml(verifiedFixedCount)}</span> &nbsp;|&nbsp; <strong>Still Failing:</strong> <span style="color:#dc2626;">${escapeHtml(stillFailingCount)}</span></p>
              ${adminNote ? `<p><strong>Admin Note:</strong> ${escapeHtml(adminNote)}</p>` : ''}
              <p style="font-size:12px;color:#475569;">Sign in to <strong>Shellkode Security Audit → Remediation Tracker</strong> to inspect every validated finding and close completed items.</p>
            </div>
          </div>`,
        });

        logAudit(adminEmail, 'VALIDATION_RERUN_COMPLETED', 'validation_request', vr.id, `${verifiedFixedCount} fixed, ${stillFailingCount} still failing`);
      },
    });

    const updated = db.prepare('SELECT * FROM validation_requests WHERE id = ?').get(vr.id);
    const client = db.prepare('SELECT name FROM clients WHERE id = ?').get(vr.client_id);
    res.status(202).json({
      async: true,
      batch: started.batch,
      request: {
        ...updated,
        client_name: client?.name || '',
        finding_keys: findingKeys,
        validation_results: parseJsonSafe(updated.validation_results, []),
      },
    });
  } catch (err) {
    db.prepare(`UPDATE validation_requests SET status = 'PENDING', admin_note = ? WHERE id = ?`).run(
      `Rerun failed: ${err.message}`,
      vr.id
    );
    res.status(400).json({ error: err.message });
  }
});

router.post('/validation-requests/:id/reject', requireAuth, requireRole(ROLES.ADMIN), (req, res) => {
  const vr = db.prepare('SELECT * FROM validation_requests WHERE id = ?').get(req.params.id);
  if (!vr) return res.status(404).json({ error: 'Validation request not found.' });
  const adminNote = String(req.body?.admin_note || 'Returned for further review').trim();
  const now = new Date().toISOString();

  db.prepare(`UPDATE validation_requests SET status = 'REJECTED', admin_note = ?, reviewed_by = ?, completed_at = ? WHERE id = ?`).run(
    adminNote,
    req.user.email,
    now,
    vr.id
  );

  createNotification({
    userId: vr.requested_by_user_id,
    title: `Validation Request Returned: ${vr.account_name}`,
    message: `Admin (${req.user.name}) returned your re-scan request. Note: ${adminNote}`,
    type: 'VALIDATION_REJECTED',
    entityType: 'validation_request',
    entityId: vr.id,
  });

  logAudit(req.user.email, 'VALIDATION_REQUEST_REJECTED', 'validation_request', vr.id, adminNote);
  res.json({ success: true });
});

router.post('/validation-requests/:id/acknowledge', requireAuth, requireRole(ROLES.ADMIN, ROLES.ANALYST), (req, res) => {
  const vr = db.prepare('SELECT * FROM validation_requests WHERE id = ?').get(req.params.id);
  if (!vr) return res.status(404).json({ error: 'Validation request not found.' });
  const closeVerified = req.body?.close_verified !== false;
  const now = new Date().toISOString();

  db.prepare('UPDATE validation_requests SET analyst_acknowledged_at = ? WHERE id = ?').run(now, vr.id);

  if (closeVerified) {
    const results = parseJsonSafe(vr.validation_results, []);
    for (const r of results) {
      if (r.result === 'VERIFIED_FIXED') {
        db.prepare(`UPDATE finding_remediation SET status = 'CLOSED', updated_by = ?, updated_at = ? WHERE account_db_id = ? AND finding_key = ?`).run(
          req.user.email,
          now,
          vr.account_db_id,
          r.finding_key
        );
      }
    }
  }

  logAudit(req.user.email, 'VALIDATION_ACKNOWLEDGED', 'validation_request', vr.id, closeVerified ? 'Closed verified fixed items' : 'Acknowledged');
  res.json({ success: true });
});

// --- In-App Notifications ---
router.get('/notifications', requireAuth, (req, res) => {
  const rows = db
    .prepare(
      `SELECT * FROM notifications
       WHERE user_id = ? OR target_role = ?
       ORDER BY created_at DESC LIMIT 40`
    )
    .all(req.user.id, req.user.role);
  const unreadCount = rows.filter((r) => !r.is_read).length;
  res.json({
    notifications: rows.map((r) => ({ ...r, is_read: Boolean(r.is_read) })),
    unread_count: unreadCount,
  });
});

router.post('/notifications/:id/read', requireAuth, (req, res) => {
  db.prepare('UPDATE notifications SET is_read = 1 WHERE id = ? AND (user_id = ? OR target_role = ?)').run(
    req.params.id,
    req.user.id,
    req.user.role
  );
  res.json({ success: true });
});

router.post('/notifications/read-all', requireAuth, (req, res) => {
  db.prepare('UPDATE notifications SET is_read = 1 WHERE user_id = ? OR target_role = ?').run(req.user.id, req.user.role);
  res.json({ success: true });
});

export default router;
