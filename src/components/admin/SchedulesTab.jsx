import React, { useState } from 'react';
import { CalendarClock, Plus, Play, Trash2, Power } from 'lucide-react';
import { apiFetch, formatDate } from '../../lib/api.js';
import { Modal } from '../ui.jsx';

const CRON_PRESETS = {
  DAILY: '0 2 * * *',
  WEEKLY: '0 2 * * 1',
  MONTHLY: '0 2 1 * *',
  CUSTOM_CRON: '0 */6 * * *',
};

export default function SchedulesTab({ schedules, clients, accounts, onRefresh, onNotify }) {
  const [modalOpen, setModalOpen] = useState(false);
  const [runningId, setRunningId] = useState(null);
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
      onNotify(`Schedule "${s.name}" executed (${res.batch?.completed_accounts}/${res.batch?.total_accounts} accounts). Ack email: ${res.batch?.ack_email_status || 'N/A'}`);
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

  return (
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
                        <Play className="w-3 h-3" /> {runningId === s.id ? 'Running...' : 'Run Now'}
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
