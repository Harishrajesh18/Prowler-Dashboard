import cron from 'node-cron';
import { db, parseJsonSafe, logAudit } from '../db.js';
import { startScanBatchAsync } from './scanner.js';

const activeTasks = new Map();

function computeNextRunLabel(cronExpression) {
  if (!cronExpression) return null;
  const parts = String(cronExpression).trim().split(/\s+/);
  if (parts.length !== 5) return null;
  const [min, hr, dom, mon, dow] = parts;
  const hh = hr.padStart(2, '0');
  const mm = min.padStart(2, '0');
  const now = new Date();
  const next = new Date(now);
  next.setSeconds(0, 0);

  if (/^\d+$/.test(min) && /^\d+$/.test(hr)) {
    next.setHours(Number(hr), Number(min), 0, 0);
    if (dom === '*' && mon === '*' && dow === '*') {
      if (next <= now) next.setDate(next.getDate() + 1);
      return next.toISOString();
    }
    if (dom === '*' && mon === '*' && /^\d+$/.test(dow)) {
      const targetDow = Number(dow) % 7;
      let diff = (targetDow - next.getDay() + 7) % 7;
      if (diff === 0 && next <= now) diff = 7;
      next.setDate(next.getDate() + diff);
      return next.toISOString();
    }
    if (/^\d+$/.test(dom) && mon === '*') {
      next.setDate(Number(dom));
      if (next <= now) next.setMonth(next.getMonth() + 1);
      return next.toISOString();
    }
  }
  return `Cron: ${cronExpression} (${hh}:${mm})`;
}

export function resolveScheduleAccounts(schedule) {
  if (schedule.scope_type === 'ALL_CLIENTS') {
    return db.prepare('SELECT id FROM aws_accounts WHERE is_active = 1').all().map((r) => r.id);
  }
  if (schedule.scope_type === 'CLIENT') {
    return db
      .prepare('SELECT id FROM aws_accounts WHERE client_id = ? AND is_active = 1')
      .all(schedule.target_id)
      .map((r) => r.id);
  }
  if (schedule.scope_type === 'ACCOUNT') {
    return schedule.target_id ? [schedule.target_id] : [];
  }
  return [];
}

export function triggerScheduleNow(scheduleId, triggeredBy = 'scheduler') {
  const schedule = db.prepare('SELECT * FROM schedules WHERE id = ?').get(scheduleId);
  if (!schedule) throw new Error('Schedule not found');

  const accountIds = resolveScheduleAccounts(schedule);
  const regionsOverride = parseJsonSafe(schedule.regions_override, []);
  const now = new Date().toISOString();

  db.prepare('UPDATE schedules SET last_run_at = ?, next_run_at = ?, updated_at = ? WHERE id = ?').run(
    now,
    computeNextRunLabel(schedule.cron_expression),
    now,
    schedule.id
  );

  logAudit(triggeredBy, 'SCHEDULE_TRIGGERED', 'schedule', schedule.id, schedule.name);

  return startScanBatchAsync({
    name: `[Scheduled] ${schedule.name}`,
    triggerType: 'SCHEDULED',
    scheduleId: schedule.id,
    triggeredBy,
    targetScope: `${schedule.scope_type}:${schedule.target_id || 'ALL'}`,
    accountIds,
    regionsOverride: regionsOverride.length ? regionsOverride : null,
    preferMode: 'AUTO',
    sendAckEmail: Boolean(schedule.send_ack_email),
  });
}

export function registerScheduleTask(schedule) {
  unregisterScheduleTask(schedule.id);
  if (!schedule.is_enabled) return;
  if (!cron.validate(schedule.cron_expression)) return;

  const task = cron.schedule(schedule.cron_expression, () => {
    try {
      triggerScheduleNow(schedule.id, 'cron-scheduler');
    } catch (err) {
      logAudit('cron-scheduler', 'SCHEDULE_FAILED', 'schedule', schedule.id, err.message);
    }
  });

  activeTasks.set(schedule.id, task);
}

export function unregisterScheduleTask(scheduleId) {
  const existing = activeTasks.get(scheduleId);
  if (existing) {
    existing.stop();
    activeTasks.delete(scheduleId);
  }
}

export function syncAllSchedules() {
  for (const id of activeTasks.keys()) unregisterScheduleTask(id);
  const schedules = db.prepare('SELECT * FROM schedules').all();
  for (const s of schedules) {
    const nextRun = computeNextRunLabel(s.cron_expression);
    if (nextRun && nextRun !== s.next_run_at) {
      db.prepare('UPDATE schedules SET next_run_at = ? WHERE id = ?').run(nextRun, s.id);
    }
    if (s.is_enabled) {
      registerScheduleTask(s);
    }
  }
}

export function getNextRunPreview(cronExpression) {
  return computeNextRunLabel(cronExpression);
}
