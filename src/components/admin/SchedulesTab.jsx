import React, { useState, useEffect, useMemo } from 'react';
import { CalendarClock, Plus, Play, Trash2, Power, Settings2, Save, Clock, RefreshCw } from 'lucide-react';
import { apiFetch, formatDate } from '../../lib/api.js';
import { Modal, StatusBadge, formatDuration } from '../ui.jsx';

const CRON_PRESETS = {
  DAILY: '0 2 * * *',
  WEEKLY: '0 2 * * 1',
  MONTHLY: '0 2 1 * *',
  CUSTOM_CRON: '0 */6 * * *',
};

export default function SchedulesTab({ schedules, clients, accounts, onRefresh, onNotify }) {
  const [modalOpen, setModalOpen] = useState(false);
  const [runningId, setRunningId] = useState(null);
  const [settings, setSettings] = useState({
    manual_trigger_mode: 'QUEUE',
    scheduled_job_mode: 'QUEUE',
    updated_by: '',
    updated_at: '',
  });
  const [savingSettings, setSavingSettings] = useState(false);
  const [batches, setBatches] = useState([]);
  const [queueStatus, setQueueStatus] = useState(null);
  const [form, setForm] = useState({
    name: '',
    description: '',
    scope_type: 'ALL_CLIENTS',
    target_id: '',
    frequency: 'WEEKLY',
    cron_expression: CRON_PRESETS.WEEKLY,
    is_enabled: true,
    send_ack_email: true,
  });

  const loadProcessingAndBatches = async () => {
    try {
      const [procRes, scanRes] = await Promise.all([
        apiFetch('/api/settings/processing'),
        apiFetch('/api/scans'),
      ]);
      if (procRes.settings) setSettings(procRes.settings);
      setQueueStatus(procRes.queue_status || scanRes.queue_status || null);
      setBatches(scanRes.batches || []);
    } catch {
      // silent
    }
  };

  useEffect(() => {
    loadProcessingAndBatches();
  }, []);

  const scheduledBatches = useMemo(
    () => batches.filter((b) => b.trigger_type === 'SCHEDULED' || b.queue_lane === 'SCHEDULED'),
    [batches]
  );

  const hasActiveJobs = useMemo(
    () =>
      batches.some((b) => b.status === 'RUNNING' || b.status === 'QUEUED') ||
      (queueStatus?.scheduled?.active?.length || 0) > 0 ||
      (queueStatus?.scheduled?.pending?.length || 0) > 0,
    [batches, queueStatus]
  );

  useEffect(() => {
    if (!hasActiveJobs) return;
    const id = setInterval(() => {
      loadProcessingAndBatches();
      onRefresh();
    }, 4000);
    return () => clearInterval(id);
  }, [hasActiveJobs]);

  const saveProcessingSettings = async () => {
    setSavingSettings(true);
    try {
      const res = await apiFetch('/api/settings/processing', {
        method: 'PUT',
        body: {
          manual_trigger_mode: settings.manual_trigger_mode,
          scheduled_job_mode: settings.scheduled_job_mode,
        },
      });
      setSettings(res.settings);
      setQueueStatus(res.queue_status);
      onNotify(`Saved: Manual = ${res.settings.manual_trigger_mode}, Scheduled = ${res.settings.scheduled_job_mode}.`);
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setSavingSettings(false);
    }
  };

  const handleFreqChange = (freq) => {
    setForm((f) => ({ ...f, frequency: freq, cron_expression: CRON_PRESETS[freq] || f.cron_expression }));
  };

  const createSchedule = async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/schedules', { method: 'POST', body: form });
      onNotify('Automated scan schedule created.');
      setModalOpen(false);
      setForm({
        name: '',
        description: '',
        scope_type: 'ALL_CLIENTS',
        target_id: '',
        frequency: 'WEEKLY',
        cron_expression: CRON_PRESETS.WEEKLY,
        is_enabled: true,
        send_ack_email: true,
      });
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const toggleEnabled = async (s) => {
    try {
      await apiFetch(`/api/schedules/${s.id}`, { method: 'PUT', body: { is_enabled: !s.is_enabled } });
      onNotify(`${s.name} ${s.is_enabled ? 'paused' : 'enabled'}.`);
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const runNow = async (s) => {
    setRunningId(s.id);
    try {
      const res = await apiFetch(`/api/schedules/${s.id}/run-now`, { method: 'POST' });
      onNotify(
        res.acknowledgement ||
          `Schedule "${s.name}" ${res.queued ? `queued (#${res.queue_position})` : 'started processing'}.`
      );
      await loadProcessingAndBatches();
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setRunningId(null);
    }
  };

  const deleteSchedule = async (s) => {
    if (!confirm(`Delete schedule "${s.name}"?`)) return;
    try {
      await apiFetch(`/api/schedules/${s.id}`, { method: 'DELETE' });
      onNotify('Schedule deleted.');
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const describeScope = (s) => {
    if (s.scope_type === 'ALL_CLIENTS') return 'All Clients & Accounts';
    if (s.scope_type === 'CLIENT') {
      const c = clients.find((x) => x.id === s.target_id);
      return `Client: ${c?.name || s.target_id}`;
    }
    const a = accounts.find((x) => x.id === s.target_id);
    return `Account: ${a ? `${a.account_name} (${a.account_id})` : s.target_id}`;
  };

  const resolveScopeNames = (s) => {
    if (s.scope_type === 'ALL_CLIENTS') {
      return { clientName: 'All Clients', accountName: `${accounts.length} active account(s)` };
    }
    if (s.scope_type === 'CLIENT') {
      const c = clients.find((x) => x.id === s.target_id);
      const cAccs = accounts.filter((a) => a.client_id === s.target_id);
      return {
        clientName: c?.name || s.target_id,
        accountName: cAccs.map((a) => `${a.account_name} (${a.account_id})`).join(', ') || 'No accounts',
      };
    }
    const a = accounts.find((x) => x.id === s.target_id);
    return {
      clientName: a?.client_name || '—',
      accountName: a ? `${a.account_name} (${a.account_id})` : s.target_id,
    };
  };

  // Combine Scheduled (enabled cron entries) + Pending + Processing + Completed scheduled executions
  const executionMonitorRows = useMemo(() => {
    const rows = [];
    for (const s of schedules.filter((x) => x.is_enabled)) {
      const names = resolveScopeNames(s);
      rows.push({
        id: `sched_${s.id}`,
        name: s.name,
        client_names: names.clientName,
        account_names: names.accountName,
        status: 'SCHEDULED',
        time_label: `Next: ${formatDate(s.next_run_at)}`,
        processing_time: s.cron_expression,
        duration_seconds: null,
        note: `Frequency: ${s.frequency}`,
      });
    }
    for (const b of scheduledBatches) {
      const displayStatus =
        b.status === 'QUEUED' ? 'PENDING' : b.status === 'RUNNING' ? 'PROCESSING' : b.status;
      const startRef = b.processing_started_at || b.started_at;
      const note =
        b.status === 'QUEUED'
          ? `Queue Position #${b.queue_position || 1} — will start automatically when current scheduled job completes.`
          : b.status === 'RUNNING'
            ? `Processing ${b.completed_accounts}/${b.total_accounts} account(s)`
            : `${b.completed_accounts}/${b.total_accounts} succeeded${b.failed_accounts > 0 ? ` (${b.failed_accounts} failed)` : ''}`;
      rows.push({
        id: `batch_${b.id}`,
        name: b.name,
        client_names: b.client_names || '—',
        account_names: b.account_names || '—',
        status: displayStatus,
        time_label:
          b.status === 'QUEUED'
            ? `Queued: ${formatDate(b.queued_at || b.started_at)}`
            : `Started: ${formatDate(startRef)}`,
        processing_time: b.completed_at ? `Ended: ${formatDate(b.completed_at)}` : b.status === 'RUNNING' ? 'In progress...' : 'Waiting',
        duration_seconds: b.duration_seconds,
        note,
      });
    }
    return rows;
  }, [schedules, scheduledBatches, clients, accounts]);

  return (
    <div className="space-y-5">
      {/* Independent Processing Behaviour Settings (Admin Only) */}
      <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-xs space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Settings2 className="w-4 h-4 text-indigo-600" />
              Scan Processing Behaviour Settings (Admin Only)
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Independently configure concurrency for <strong>Manual Triggers</strong> and <strong>Scheduled Jobs</strong>.
              {' '}<strong>Queue</strong> processes 1 at a time; <strong>Parallel</strong> runs up to 2 simultaneously.
            </p>
          </div>
          <button
            onClick={saveProcessingSettings}
            disabled={savingSettings}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold disabled:opacity-50"
          >
            <Save className="w-3.5 h-3.5" />
            {savingSettings ? 'Saving...' : 'Save Settings'}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="rounded-xl border border-slate-200 bg-slate-50/60 p-4 space-y-2">
            <label className="block text-xs font-bold text-slate-800">Manual Trigger Behaviour</label>
            <select
              value={settings.manual_trigger_mode}
              onChange={(e) => setSettings((s) => ({ ...s, manual_trigger_mode: e.target.value }))}
              className="w-full px-3 py-2 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="QUEUE">Queue — 1 manual report at a time (auto-start next)</option>
              <option value="PARALLEL">Parallel — Up to 2 manual reports simultaneously</option>
            </select>
            <div className="text-[11px] text-slate-500">
              Live lane: <strong>{queueStatus?.manual?.active?.length || 0}</strong> processing ·{' '}
              <strong>{queueStatus?.manual?.pending?.length || 0}</strong> pending
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-slate-50/60 p-4 space-y-2">
            <label className="block text-xs font-bold text-slate-800">Scheduled Job Behaviour</label>
            <select
              value={settings.scheduled_job_mode}
              onChange={(e) => setSettings((s) => ({ ...s, scheduled_job_mode: e.target.value }))}
              className="w-full px-3 py-2 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="QUEUE">Queue — 1 scheduled report at a time</option>
              <option value="PARALLEL">Parallel — Up to 2 scheduled reports simultaneously</option>
            </select>
            <div className="text-[11px] text-slate-500">
              Live lane: <strong>{queueStatus?.scheduled?.active?.length || 0}</strong> processing ·{' '}
              <strong>{queueStatus?.scheduled?.pending?.length || 0}</strong> pending
            </div>
          </div>
        </div>
        {settings.updated_at && (
          <div className="text-[10px] text-slate-400">
            Last updated by {settings.updated_by || 'system'} on {formatDate(settings.updated_at)}
          </div>
        )}
      </div>

      {/* Scheduled Jobs CRUD */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between bg-slate-50/60">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <CalendarClock className="w-4 h-4 text-indigo-600" />
              Automated Scan Schedule Management
            </h3>
            <p className="text-xs text-slate-500">Schedule recurring Prowler scans and auto-send completion acknowledgements to Admin Mail ID(s).</p>
          </div>
          <button onClick={() => setModalOpen(true)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold">
            <Plus className="w-3.5 h-3.5" /> New Schedule
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/70 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-2.5">Schedule Name</th>
                <th className="px-4 py-2.5">Target Scope</th>
                <th className="px-4 py-2.5">Frequency / Cron</th>
                <th className="px-4 py-2.5">Next Run</th>
                <th className="px-4 py-2.5">Last Run</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {schedules.length === 0 ? (
                <tr><td colSpan="7" className="px-4 py-8 text-center text-slate-400">No schedules configured.</td></tr>
              ) : (
                schedules.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-50">
                    <td className="px-4 py-3">
                      <div className="font-bold text-slate-900">{s.name}</div>
                      <div className="text-[11px] text-slate-500">{s.description}</div>
                    </td>
                    <td className="px-4 py-3 font-medium text-slate-700">{describeScope(s)}</td>
                    <td className="px-4 py-3">
                      <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-bold text-[10px] mr-1.5">{s.frequency}</span>
                      <span className="font-mono text-[11px] text-slate-600">{s.cron_expression}</span>
                    </td>
                    <td className="px-4 py-3 text-[11px] text-slate-600 whitespace-nowrap">{formatDate(s.next_run_at)}</td>
                    <td className="px-4 py-3 text-[11px] text-slate-500 whitespace-nowrap">{formatDate(s.last_run_at)}</td>
                    <td className="px-4 py-3">
                      <button
                        onClick={() => toggleEnabled(s)}
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[10px] font-bold border transition ${s.is_enabled ? 'bg-emerald-50 text-emerald-700 border-emerald-200' : 'bg-slate-100 text-slate-500 border-slate-200'}`}
                      >
                        <Power className="w-3 h-3" /> {s.is_enabled ? 'Enabled' : 'Paused'}
                      </button>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex gap-1">
                        <button
                          disabled={runningId === s.id}
                          onClick={() => runNow(s)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-[11px] font-bold disabled:opacity-50"
                        >
                          <Play className="w-3 h-3" /> {runningId === s.id ? 'Queuing...' : 'Run Now'}
                        </button>
                        <button onClick={() => deleteSchedule(s)} className="p-1.5 rounded-lg border border-red-200 hover:bg-red-50 text-red-600"><Trash2 className="w-3.5 h-3.5" /></button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scheduled Job Status Monitor (Scheduled / Pending / Processing / Completed) */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50/70 flex items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Clock className="w-4 h-4 text-amber-600" />
              Scheduled Job Queue &amp; Status Monitor
            </h3>
            <p className="text-[11px] text-slate-500">
              Tracks Scheduled, Pending, Processing, and Completed jobs with client/account names and processing times.
            </p>
          </div>
          <button
            onClick={loadProcessingAndBatches}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-xs font-semibold"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/60 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-2.5">Job Name</th>
                <th className="px-4 py-2.5">Client Name</th>
                <th className="px-4 py-2.5">Account Name</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Processing Times</th>
                <th className="px-4 py-2.5">Duration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {executionMonitorRows.length === 0 ? (
                <tr><td colSpan="6" className="px-4 py-6 text-center text-slate-400">No scheduled jobs recorded yet.</td></tr>
              ) : (
                executionMonitorRows.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-50">
                    <td className="px-4 py-2.5">
                      <div className="font-semibold text-slate-900">{row.name}</div>
                      <div className="text-[10px] text-slate-500 mt-0.5">{row.note}</div>
                    </td>
                    <td className="px-4 py-2.5 font-medium text-slate-800">{row.client_names}</td>
                    <td className="px-4 py-2.5 text-slate-600 max-w-xs">{row.account_names}</td>
                    <td className="px-4 py-2.5"><StatusBadge status={row.status} /></td>
                    <td className="px-4 py-2.5 text-[11px] text-slate-600 whitespace-nowrap">
                      <div>{row.time_label}</div>
                      <div className="text-slate-400">{row.processing_time}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-700 whitespace-nowrap">
                      {formatDuration(row.duration_seconds)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <Modal open={modalOpen} title="Create Scan Schedule" onClose={() => setModalOpen(false)} maxWidth="max-w-lg">
        <form onSubmit={createSchedule} className="space-y-3.5 text-xs">
          <div>
            <label className="block font-bold text-slate-700 mb-1">Schedule Name <span className="text-red-500">*</span></label>
            <input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" placeholder="e.g., Weekly Executive Posture Scan" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-bold text-slate-700 mb-1">Target Scope</label>
              <select value={form.scope_type} onChange={(e) => setForm({ ...form, scope_type: e.target.value, target_id: '' })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white">
                <option value="ALL_CLIENTS">All Clients</option>
                <option value="CLIENT">Specific Client</option>
                <option value="ACCOUNT">Specific Account</option>
              </select>
            </div>
            <div>
              <label className="block font-bold text-slate-700 mb-1">Frequency</label>
              <select value={form.frequency} onChange={(e) => handleFreqChange(e.target.value)} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white">
                <option value="DAILY">Daily</option>
                <option value="WEEKLY">Weekly</option>
                <option value="MONTHLY">Monthly</option>
                <option value="CUSTOM_CRON">Custom Cron</option>
              </select>
            </div>
          </div>

          {form.scope_type === 'CLIENT' && (
            <div>
              <label className="block font-bold text-slate-700 mb-1">Select Client <span className="text-red-500">*</span></label>
              <select required value={form.target_id} onChange={(e) => setForm({ ...form, target_id: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white">
                <option value="">Choose client...</option>
                {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
              </select>
            </div>
          )}

          {form.scope_type === 'ACCOUNT' && (
            <div>
              <label className="block font-bold text-slate-700 mb-1">Select Account <span className="text-red-500">*</span></label>
              <select required value={form.target_id} onChange={(e) => setForm({ ...form, target_id: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white">
                <option value="">Choose account...</option>
                {accounts.map((a) => <option key={a.id} value={a.id}>{a.client_name} — {a.account_name} ({a.account_id})</option>)}
              </select>
            </div>
          )}

          <div>
            <label className="block font-bold text-slate-700 mb-1">Cron Expression (5-field) <span className="text-red-500">*</span></label>
            <input required value={form.cron_expression} onChange={(e) => setForm({ ...form, cron_expression: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono" />
          </div>

          <div>
            <label className="block font-bold text-slate-700 mb-1">Description</label>
            <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" />
          </div>

          <label className="flex items-center gap-2 font-semibold text-slate-700">
            <input type="checkbox" checked={form.send_ack_email} onChange={(e) => setForm({ ...form, send_ack_email: e.target.checked })} className="rounded" />
            Send completion acknowledgement email to Admin Mail ID(s) when finished
          </label>

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setModalOpen(false)} className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 text-white font-bold hover:bg-indigo-700">Create Schedule</button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
