import React, { useState, useEffect } from 'react';
import { Play, XCircle, CheckCircle2, RefreshCw, ShieldCheck } from 'lucide-react';
import { apiFetch, formatDate } from '../../lib/api.js';
import { Modal } from '../ui.jsx';

export default function ValidationRequestsTab({ onNotify, onNotificationsChanged }) {
  const [requests, setRequests] = useState([]);
  const [loading, setLoading] = useState(true);
  const [rerunModal, setRerunModal] = useState({ open: false, request: null, mode: 'AUTO', note: '' });
  const [rejectModal, setRejectModal] = useState({ open: false, request: null, note: '' });
  const [busyId, setBusyId] = useState(null);

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const res = await apiFetch('/api/validation-requests');
      setRequests(res.requests || []);
    } catch (err) {
      if (!silent) onNotify(err.message, 'error');
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    const running = requests.some((r) => r.status === 'RUNNING');
    if (!running) return;
    const id = setInterval(() => load(true), 4000);
    return () => clearInterval(id);
  }, [requests]);

  const executeRerun = async (e) => {
    e.preventDefault();
    const vr = rerunModal.request;
    if (!vr) return;
    setBusyId(vr.id);
    setRerunModal({ open: false, request: null, mode: 'AUTO', note: '' });
    try {
      const res = await apiFetch(`/api/validation-requests/${vr.id}/rerun`, {
        method: 'POST',
        body: { mode: rerunModal.mode, admin_note: rerunModal.note },
      });
      if (res.async) {
        onNotify(`Validation rerun started in background for ${vr.account_name}. Results & analyst notification will trigger automatically when finished.`);
      } else {
        onNotify(
          `Rerun completed for ${vr.account_name}: ${res.request.verified_fixed_count} Verified Fixed · ${res.request.still_failing_count} Still Failing. Analyst notified!`
        );
      }
      await load(true);
      if (onNotificationsChanged) onNotificationsChanged();
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setBusyId(null);
    }
  };

  const executeReject = async (e) => {
    e.preventDefault();
    const vr = rejectModal.request;
    if (!vr) return;
    try {
      await apiFetch(`/api/validation-requests/${vr.id}/reject`, {
        method: 'POST',
        body: { admin_note: rejectModal.note },
      });
      onNotify(`Request returned to ${vr.requested_by_name}.`);
      setRejectModal({ open: false, request: null, note: '' });
      await load();
      if (onNotificationsChanged) onNotificationsChanged();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  return (
    <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-200 bg-slate-50/60 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-indigo-600" />
            Analyst Re-Scan Validation Queue
          </h3>
          <p className="text-xs text-slate-500">
            Rerun scans on accounts requested by Security Analysts. Results auto-compare each finding and notify the analyst immediately.
          </p>
        </div>
        <button onClick={load} className="p-1.5 rounded-lg border border-slate-300 hover:bg-slate-100 text-slate-600">
          <RefreshCw className="w-3.5 h-3.5" />
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="bg-slate-100/70 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
              <th className="px-4 py-2.5">Client / Account</th>
              <th className="px-4 py-2.5">Requested By</th>
              <th className="px-4 py-2.5">Items Marked Fixed</th>
              <th className="px-4 py-2.5">Status / Results</th>
              <th className="px-4 py-2.5">Analyst Note</th>
              <th className="px-4 py-2.5">Raised</th>
              <th className="px-4 py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {loading && requests.length === 0 ? (
              <tr><td colSpan="7" className="px-4 py-8 text-center text-slate-400">Loading validation queue...</td></tr>
            ) : requests.length === 0 ? (
              <tr><td colSpan="7" className="px-4 py-8 text-center text-slate-400">No re-scan validation requests yet.</td></tr>
            ) : (
              requests.map((vr) => (
                <tr key={vr.id} className="hover:bg-slate-50">
                  <td className="px-4 py-3">
                    <div className="font-bold text-slate-900">{vr.client_name}</div>
                    <div className="text-[11px] text-slate-600">{vr.account_name} (<span className="font-mono">{vr.account_id}</span>)</div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-semibold text-slate-800">{vr.requested_by_name}</div>
                    <div className="text-[11px] text-slate-500">{vr.requested_by_email}</div>
                  </td>
                  <td className="px-4 py-3 font-bold text-slate-900">{vr.finding_keys.length}</td>
                  <td className="px-4 py-3">
                    <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${
                      vr.status === 'COMPLETED' ? 'bg-emerald-50 text-emerald-700 border-emerald-200' :
                      vr.status === 'PENDING' ? 'bg-amber-50 text-amber-700 border-amber-200' :
                      vr.status === 'RUNNING' ? 'bg-blue-50 text-blue-700 border-blue-200' :
                      'bg-red-50 text-red-700 border-red-200'
                    }`}>
                      {vr.status}
                    </span>
                    {vr.status === 'COMPLETED' && (
                      <div className="text-[11px] font-bold mt-1">
                        <span className="text-emerald-600">{vr.verified_fixed_count} Fixed</span> ·{' '}
                        <span className="text-red-600">{vr.still_failing_count} Failing</span>
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3 text-[11px] text-slate-600 max-w-[200px]">{vr.analyst_note || '—'}</td>
                  <td className="px-4 py-3 text-[11px] text-slate-500 whitespace-nowrap">{formatDate(vr.created_at)}</td>
                  <td className="px-4 py-3 text-right whitespace-nowrap">
                    {vr.status === 'PENDING' ? (
                      <div className="inline-flex gap-1.5">
                        <button
                          disabled={busyId === vr.id}
                          onClick={() => setRerunModal({ open: true, request: vr, mode: 'DEMO', note: '' })}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-bold disabled:opacity-50"
                        >
                          <Play className="w-3 h-3" /> {busyId === vr.id ? 'Running...' : 'Rerun & Verify'}
                        </button>
                        <button
                          onClick={() => setRejectModal({ open: true, request: vr, note: '' })}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-red-200 bg-red-50 text-red-700 hover:bg-red-100 text-[11px] font-bold"
                        >
                          <XCircle className="w-3 h-3" /> Return
                        </button>
                      </div>
                    ) : vr.status === 'COMPLETED' ? (
                      <span className="inline-flex items-center gap-1 text-emerald-700 font-semibold text-[11px]">
                        <CheckCircle2 className="w-3.5 h-3.5" /> Analyst Notified
                      </span>
                    ) : (
                      <span className="text-slate-400 text-[11px]">{vr.status}</span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Rerun Confirmation Modal */}
      <Modal
        open={rerunModal.open}
        title="Rerun Account Scan & Auto-Validate Fixes"
        subtitle={rerunModal.request ? `${rerunModal.request.client_name} — ${rerunModal.request.account_name} (${rerunModal.request.account_id})` : ''}
        onClose={() => setRerunModal({ open: false, request: null, mode: 'AUTO', note: '' })}
        maxWidth="max-w-lg"
      >
        <form onSubmit={executeRerun} className="space-y-4 text-xs">
          <p className="text-slate-600 leading-relaxed">
            Running this scan will automatically compare all <strong>{rerunModal.request?.finding_keys.length || 0}</strong> marked vulnerability item(s) against the new results and notify <strong>{rerunModal.request?.requested_by_name}</strong> immediately.
          </p>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Scan Mode</label>
            <select
              value={rerunModal.mode}
              onChange={(e) => setRerunModal((m) => ({ ...m, mode: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg border border-slate-300"
            >
              <option value="AUTO">Auto (Live Prowler CLI if ready)</option>
              <option value="LIVE">Live Prowler CLI (Real AWS Account)</option>
              <option value="DEMO">Demo Simulation (Local Testing)</option>
            </select>
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Admin Note (sent to analyst)</label>
            <textarea
              rows={2}
              value={rerunModal.note}
              onChange={(e) => setRerunModal((m) => ({ ...m, note: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg border border-slate-300"
              placeholder="e.g., Rerun triggered after change approval."
            />
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setRerunModal({ open: false, request: null, mode: 'AUTO', note: '' })} className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold">Cancel</button>
            <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold">
              <Play className="w-3.5 h-3.5" /> Approve &amp; Rerun Scan
            </button>
          </div>
        </form>
      </Modal>

      {/* Reject Modal */}
      <Modal
        open={rejectModal.open}
        title="Return Validation Request"
        onClose={() => setRejectModal({ open: false, request: null, note: '' })}
        maxWidth="max-w-md"
      >
        <form onSubmit={executeReject} className="space-y-4 text-xs">
          <div>
            <label className="block font-bold text-slate-700 mb-1">Reason / Feedback for Security Analyst <span className="text-red-500">*</span></label>
            <textarea
              required
              rows={3}
              value={rejectModal.note}
              onChange={(e) => setRejectModal((m) => ({ ...m, note: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg border border-slate-300"
              placeholder="e.g., Change window not approved yet; please confirm deployment first."
            />
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setRejectModal({ open: false, request: null, note: '' })} className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-700 text-white font-bold">Return Request</button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
