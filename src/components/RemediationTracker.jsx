import React, { useState, useEffect, useMemo } from 'react';
import {
  CheckSquare,
  Square,
  Send,
  CheckCircle2,
  XCircle,
  Clock,
  Wrench,
  Search,
  RefreshCw,
  ShieldCheck,
  AlertTriangle,
  MessageSquarePlus,
} from 'lucide-react';
import { apiFetch, formatDate } from '../lib/api.js';
import { Modal } from './ui.jsx';

const STATUS_META = {
  OPEN: { label: 'Open', cls: 'bg-slate-100 text-slate-700 border-slate-300' },
  IN_PROGRESS: { label: 'In Progress', cls: 'bg-blue-50 text-blue-700 border-blue-200' },
  FIXED_PENDING_VERIFICATION: { label: 'Fixed — Pending Admin Rerun', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  VERIFIED_FIXED: { label: 'Verified Fixed', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  STILL_FAILING: { label: 'Still Failing', cls: 'bg-red-50 text-red-700 border-red-200' },
  CLOSED: { label: 'Closed', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
};

const SEV_CLS = {
  CRITICAL: 'bg-red-50 text-red-700 border-red-200',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
  MEDIUM: 'bg-amber-50 text-amber-700 border-amber-200',
  LOW: 'bg-blue-50 text-blue-700 border-blue-200',
};

export function RemediationStatusBadge({ status }) {
  const m = STATUS_META[status] || STATUS_META.OPEN;
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold border whitespace-nowrap ${m.cls}`}>
      {m.label}
    </span>
  );
}

export default function RemediationTracker({ user, onNotify, onNotificationsChanged }) {
  const [clients, setClients] = useState([]);
  const [accounts, setAccounts] = useState([]);
  const [items, setItems] = useState([]);
  const [counts, setCounts] = useState({});
  const [requests, setRequests] = useState([]);
  const [loading, setLoading] = useState(true);

  const [clientFilter, setClientFilter] = useState('ALL');
  const [accountFilter, setAccountFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [sevFilter, setSevFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [selectedKeys, setSelectedKeys] = useState(new Set());
  const [noteDraft, setNoteDraft] = useState('');
  const [markModal, setMarkModal] = useState({ open: false, status: 'FIXED_PENDING_VERIFICATION', targetItems: [] });
  const [reqModal, setReqModal] = useState({ open: false, accountDbId: '', note: '' });
  const [expandedReqId, setExpandedReqId] = useState(null);

  const canEdit = user.role === 'ADMIN' || user.role === 'ANALYST';

  const loadMetaAndRequests = async () => {
    const [cliRes, accRes, reqRes] = await Promise.all([
      apiFetch('/api/clients'),
      apiFetch('/api/accounts'),
      apiFetch('/api/validation-requests'),
    ]);
    setClients(cliRes.clients || []);
    setAccounts(accRes.accounts || []);
    setRequests(reqRes.requests || []);
  };

  const loadFindings = async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams({
        client_id: clientFilter,
        account_db_id: accountFilter,
        status: statusFilter,
        severity: sevFilter,
        search,
      });
      const res = await apiFetch(`/api/remediation/findings?${qs.toString()}`);
      setItems(res.items || []);
      setCounts(res.counts || {});
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setLoading(false);
    }
  };

  const loadAll = async () => {
    await Promise.all([loadMetaAndRequests().catch((err) => onNotify(err.message, 'error')), loadFindings()]);
  };

  useEffect(() => {
    loadMetaAndRequests().catch((err) => onNotify(err.message, 'error'));
  }, []);

  useEffect(() => {
    loadFindings();
  }, [clientFilter, accountFilter, statusFilter, sevFilter]);

  const filteredAccounts = useMemo(
    () => (clientFilter === 'ALL' ? accounts : accounts.filter((a) => a.client_id === clientFilter)),
    [accounts, clientFilter]
  );

  const toggleKey = (uniqueKey) => {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(uniqueKey)) next.delete(uniqueKey);
      else next.add(uniqueKey);
      return next;
    });
  };

  const itemUniqueId = (it) => `${it.account_db_id}||${it.finding_key}`;

  const toggleAllVisible = () => {
    if (selectedKeys.size === items.length && items.length > 0) {
      setSelectedKeys(new Set());
    } else {
      setSelectedKeys(new Set(items.map(itemUniqueId)));
    }
  };

  const selectedItemObjects = useMemo(
    () => items.filter((it) => selectedKeys.has(itemUniqueId(it))),
    [items, selectedKeys]
  );

  const submitMark = async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/remediation/mark', {
        method: 'PATCH',
        body: {
          items: markModal.targetItems,
          status: markModal.status,
          analyst_note: noteDraft,
        },
      });
      onNotify(`Marked ${markModal.targetItems.length} vulnerability item(s) as ${STATUS_META[markModal.status].label}.`);
      setMarkModal({ open: false, status: 'FIXED_PENDING_VERIFICATION', targetItems: [] });
      setNoteDraft('');
      setSelectedKeys(new Set());
      await loadFindings();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const quickMarkOne = async (item, status) => {
    try {
      await apiFetch('/api/remediation/mark', {
        method: 'PATCH',
        body: { items: [item], status },
      });
      onNotify(`Updated to ${STATUS_META[status].label}.`);
      await loadFindings();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  // Accounts that currently have FIXED_PENDING_VERIFICATION items
  const pendingAccounts = useMemo(() => {
    const map = new Map();
    for (const it of items) {
      if (it.status === 'FIXED_PENDING_VERIFICATION') {
        if (!map.has(it.account_db_id)) {
          map.set(it.account_db_id, {
            id: it.account_db_id,
            label: `${it.client_name} — ${it.account_name} (${it.account_id})`,
            count: 0,
            keys: [],
          });
        }
        const entry = map.get(it.account_db_id);
        entry.count++;
        entry.keys.push(it.finding_key);
      }
    }
    return Array.from(map.values());
  }, [items]);

  const submitValidationRequest = async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/validation-requests', {
        method: 'POST',
        body: {
          account_db_id: reqModal.accountDbId,
          analyst_note: reqModal.note,
        },
      });
      onNotify(`Validation re-scan request sent to Admin for ${res.request.account_name} (${res.request.finding_keys.length} items)!`);
      setReqModal({ open: false, accountDbId: '', note: '' });
      await loadMetaAndRequests();
      if (onNotificationsChanged) onNotificationsChanged();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const acknowledgeRequest = async (vr, closeVerified = true) => {
    try {
      await apiFetch(`/api/validation-requests/${vr.id}/acknowledge`, {
        method: 'POST',
        body: { close_verified: closeVerified },
      });
      onNotify(closeVerified ? 'Validation acknowledged & verified-fixed vulnerabilities closed!' : 'Validation acknowledged.');
      await Promise.all([loadMetaAndRequests(), loadFindings()]);
      if (onNotificationsChanged) onNotificationsChanged();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  return (
    <div className="space-y-6">
      {/* Banner Header */}
      <div className="bg-gradient-to-r from-slate-950 via-indigo-950 to-slate-900 rounded-2xl p-6 text-white flex flex-wrap items-center justify-between gap-4 shadow-sm">
        <div>
          <h1 className="text-xl font-extrabold tracking-tight flex items-center gap-2">
            <Wrench className="w-5 h-5 text-indigo-400" />
            Security Analyst Remediation Tracker
          </h1>
          <p className="text-xs text-slate-300 mt-1">
            Mark vulnerabilities as fixed → Raise a validation re-scan request to Admin → Receive auto-validated results after Admin reruns the account scan.
          </p>
        </div>
        {canEdit && (
          <button
            onClick={() => {
              const firstAcc = pendingAccounts[0]?.id || accountFilter !== 'ALL' ? accountFilter : accounts[0]?.id || '';
              setReqModal({ open: true, accountDbId: pendingAccounts[0]?.id || firstAcc, note: '' });
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-lg bg-amber-500 hover:bg-amber-600 text-slate-950 text-xs font-extrabold transition shadow-sm"
          >
            <Send className="w-3.5 h-3.5" />
            Raise Re-Scan Request to Admin
          </button>
        )}
      </div>

      {/* Pipeline Counters */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {[
          { key: 'ALL', label: 'All Tracked', color: 'border-t-slate-600 text-slate-900' },
          { key: 'OPEN', label: 'Open', color: 'border-t-slate-400 text-slate-700' },
          { key: 'IN_PROGRESS', label: 'In Progress', color: 'border-t-blue-500 text-blue-600' },
          { key: 'FIXED_PENDING_VERIFICATION', label: 'Pending Rerun', color: 'border-t-amber-500 text-amber-600' },
          { key: 'VERIFIED_FIXED', label: 'Verified Fixed', color: 'border-t-emerald-500 text-emerald-600' },
          { key: 'STILL_FAILING', label: 'Still Failing', color: 'border-t-red-500 text-red-600' },
        ].map((c) => (
          <button
            key={c.key}
            onClick={() => setStatusFilter(c.key)}
            className={`text-left bg-white rounded-xl border p-3.5 border-t-4 transition ${c.color} ${
              statusFilter === c.key ? 'border-indigo-500 ring-2 ring-indigo-500/20' : 'border-slate-200 hover:border-slate-300'
            }`}
          >
            <div className="text-[10px] font-bold uppercase text-slate-500">{c.label}</div>
            <div className="text-2xl font-extrabold mt-0.5">{loading && items.length === 0 ? '…' : (counts[c.key] || 0)}</div>
          </button>
        ))}
      </div>

      {/* Recent Validation Requests & Admin Rerun Results */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50/70 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-600" />
              Validation Requests &amp; Rerun Results
            </h2>
            <p className="text-[11px] text-slate-500">Track requests sent to Admin and inspect auto-validated fixes once reruns complete.</p>
          </div>
          <button onClick={loadAll} title="Refresh tracker & findings" className="p-1.5 rounded-lg border border-slate-300 hover:bg-slate-100 text-slate-600">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>

        {requests.length === 0 ? (
          <div className="px-5 py-6 text-center text-xs text-slate-400">
            No validation requests raised yet. Mark vulnerabilities as <strong>Fixed — Pending Admin Rerun</strong> and click <strong>Raise Re-Scan Request to Admin</strong>.
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {requests.slice(0, 6).map((vr) => {
              const expanded = expandedReqId === vr.id;
              return (
                <div key={vr.id} className="px-5 py-3.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-bold text-slate-900">
                          {vr.client_name} — {vr.account_name} ({vr.account_id})
                        </span>
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${
                          vr.status === 'COMPLETED' ? 'bg-emerald-50 text-emerald-700 border-emerald-200' :
                          vr.status === 'PENDING' ? 'bg-amber-50 text-amber-700 border-amber-200' :
                          vr.status === 'RUNNING' ? 'bg-blue-50 text-blue-700 border-blue-200' :
                          'bg-red-50 text-red-700 border-red-200'
                        }`}>
                          {vr.status}
                        </span>
                        {vr.status === 'COMPLETED' && (
                          <span className="text-[11px] font-bold">
                            <span className="text-emerald-600">{vr.verified_fixed_count} Verified Fixed</span>
                            {' · '}
                            <span className="text-red-600">{vr.still_failing_count} Still Failing</span>
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] text-slate-500">
                        Raised by <strong>{vr.requested_by_name}</strong> · {vr.finding_keys.length} finding(s) · {formatDate(vr.created_at)}
                        {vr.analyst_note && ` · Note: "${vr.analyst_note}"`}
                      </div>
                      {vr.admin_note && (
                        <div className="text-[11px] text-indigo-700">
                          Admin ({vr.reviewed_by}): "{vr.admin_note}"
                        </div>
                      )}
                    </div>

                    <div className="flex items-center gap-2">
                      {vr.validation_results.length > 0 && (
                        <button
                          onClick={() => setExpandedReqId(expanded ? null : vr.id)}
                          className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-[11px] font-bold"
                        >
                          {expanded ? 'Hide Results' : 'Validate Results'}
                        </button>
                      )}
                      {canEdit && vr.status === 'COMPLETED' && !vr.analyst_acknowledged_at && (
                        <button
                          onClick={() => acknowledgeRequest(vr, true)}
                          className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-bold"
                        >
                          Confirm &amp; Close Fixed
                        </button>
                      )}
                      {vr.analyst_acknowledged_at && (
                        <span className="inline-flex items-center gap-1 text-emerald-700 font-semibold text-[11px]">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Validated
                        </span>
                      )}
                    </div>
                  </div>

                  {expanded && vr.validation_results.length > 0 && (
                    <div className="mt-3 border border-slate-200 rounded-lg overflow-hidden">
                      <table className="w-full text-left text-[11px]">
                        <thead className="bg-slate-100 uppercase font-bold text-slate-600">
                          <tr>
                            <th className="px-3 py-2">Service</th>
                            <th className="px-3 py-2">Vulnerability</th>
                            <th className="px-3 py-2">Resource</th>
                            <th className="px-3 py-2">Region</th>
                            <th className="px-3 py-2">Rerun Result</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200">
                          {vr.validation_results.map((r) => (
                            <tr key={r.finding_key}>
                              <td className="px-3 py-2 font-mono uppercase font-semibold">{r.service_name}</td>
                              <td className="px-3 py-2 font-medium">{r.check_title}</td>
                              <td className="px-3 py-2 font-mono text-slate-500">{r.resource_uid}</td>
                              <td className="px-3 py-2 font-mono text-slate-500">{r.region}</td>
                              <td className="px-3 py-2">
                                {r.result === 'VERIFIED_FIXED' ? (
                                  <span className="inline-flex items-center gap-1 text-emerald-700 font-bold">
                                    <CheckCircle2 className="w-3.5 h-3.5" /> Verified Fixed
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1 text-red-600 font-bold">
                                    <XCircle className="w-3.5 h-3.5" /> Still Failing
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Filters & Bulk Action Bar */}
      <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-xs flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 flex-wrap">
          <select
            value={clientFilter}
            onChange={(e) => { setClientFilter(e.target.value); setAccountFilter('ALL'); }}
            className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
          >
            <option value="ALL">All Clients</option>
            {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
          <select
            value={accountFilter}
            onChange={(e) => setAccountFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
          >
            <option value="ALL">All Accounts</option>
            {filteredAccounts.map((a) => <option key={a.id} value={a.id}>{a.account_name} ({a.account_id})</option>)}
          </select>
          <select
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
          <form onSubmit={(e) => { e.preventDefault(); loadFindings(); }} className="relative flex items-center">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search finding or resource..."
              className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 w-52"
            />
          </form>
          <button
            type="button"
            onClick={loadAll}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700"
            title="Reload latest findings"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>

        {canEdit && selectedItemObjects.length > 0 && (
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-bold text-indigo-700">{selectedItemObjects.length} selected:</span>
            <button
              onClick={() => setMarkModal({ open: true, status: 'IN_PROGRESS', targetItems: selectedItemObjects })}
              className="px-2.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-[11px] font-bold"
            >
              Mark In Progress
            </button>
            <button
              onClick={() => setMarkModal({ open: true, status: 'FIXED_PENDING_VERIFICATION', targetItems: selectedItemObjects })}
              className="px-2.5 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-600 text-slate-950 text-[11px] font-bold"
            >
              Mark Fixed (Ready for Admin Rerun)
            </button>
          </div>
        )}
      </div>

      {/* Findings Table */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/80 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                {canEdit && (
                  <th className="px-3 py-3 w-10">
                    <button onClick={toggleAllVisible} className="text-slate-500 hover:text-slate-900">
                      {selectedKeys.size === items.length && items.length > 0 ? <CheckSquare className="w-4 h-4 text-indigo-600" /> : <Square className="w-4 h-4" />}
                    </button>
                  </th>
                )}
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Account / Service</th>
                <th className="px-4 py-3">Vulnerability &amp; Resource</th>
                <th className="px-4 py-3">Tracker Status</th>
                <th className="px-4 py-3">Analyst Note</th>
                {canEdit && <th className="px-4 py-3 text-right">Manual Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {loading && items.length === 0 ? (
                <tr><td colSpan="7" className="px-4 py-8 text-center text-slate-400">Loading findings...</td></tr>
              ) : items.length === 0 ? (
                <tr><td colSpan="7" className="px-4 py-8 text-center text-slate-400">No findings match the selected filters.</td></tr>
              ) : (
                items.slice(0, 150).map((it) => {
                  const uid = itemUniqueId(it);
                  const checked = selectedKeys.has(uid);
                  return (
                    <tr key={uid} className="hover:bg-slate-50">
                      {canEdit && (
                        <td className="px-3 py-3">
                          <button onClick={() => toggleKey(uid)}>
                            {checked ? <CheckSquare className="w-4 h-4 text-indigo-600" /> : <Square className="w-4 h-4 text-slate-400" />}
                          </button>
                        </td>
                      )}
                      <td className="px-4 py-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-extrabold border ${SEV_CLS[it.severity] || SEV_CLS.LOW}`}>
                          {it.severity}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-bold text-slate-900">{it.client_name}</div>
                        <div className="text-[11px] text-slate-500">{it.account_name} · <span className="font-mono uppercase">{it.service_name}</span></div>
                      </td>
                      <td className="px-4 py-3 max-w-md">
                        <div className="font-semibold text-slate-900">{it.check_title}</div>
                        <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                          {it.resource_name || it.resource_uid} · {it.region}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <RemediationStatusBadge status={it.status} />
                        {it.last_verified_at && (
                          <div className="text-[10px] text-slate-400 mt-0.5">Verified {formatDate(it.last_verified_at)}</div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-[11px] text-slate-600 max-w-[200px]">
                        {it.analyst_note ? (
                          <span>{it.analyst_note}</span>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                      {canEdit && (
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {it.status !== 'IN_PROGRESS' && it.status !== 'CLOSED' && (
                              <button
                                onClick={() => quickMarkOne(it, 'IN_PROGRESS')}
                                title="Mark In Progress"
                                className="p-1.5 rounded-lg border border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100"
                              >
                                <Clock className="w-3.5 h-3.5" />
                              </button>
                            )}
                            {it.status !== 'FIXED_PENDING_VERIFICATION' && it.status !== 'CLOSED' && (
                              <button
                                onClick={() => setMarkModal({ open: true, status: 'FIXED_PENDING_VERIFICATION', targetItems: [it] })}
                                title="Mark Fixed & Add Note"
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-amber-200 bg-amber-50 text-amber-700 hover:bg-amber-100 text-[10px] font-bold"
                              >
                                <MessageSquarePlus className="w-3 h-3" /> Mark Fixed
                              </button>
                            )}
                            {it.status === 'VERIFIED_FIXED' && (
                              <button
                                onClick={() => quickMarkOne(it, 'CLOSED')}
                                className="px-2 py-1 rounded-lg bg-emerald-600 text-white text-[10px] font-bold hover:bg-emerald-700"
                              >
                                Close
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        {items.length > 150 && (
          <div className="px-4 py-2 text-[11px] text-slate-500 bg-slate-50 border-t border-slate-200">
            Showing first 150 of {items.length} findings. Narrow with Client, Account, Service, or Severity filters.
          </div>
        )}
      </div>

      {/* Mark Status Modal */}
      <Modal
        open={markModal.open}
        title={`Mark ${markModal.targetItems.length} Vulnerability Item(s)`}
        subtitle={`New status: ${STATUS_META[markModal.status]?.label || markModal.status}`}
        onClose={() => setMarkModal({ open: false, status: 'FIXED_PENDING_VERIFICATION', targetItems: [] })}
        maxWidth="max-w-lg"
      >
        <form onSubmit={submitMark} className="space-y-4 text-xs">
          <div>
            <label className="block font-bold text-slate-700 mb-1">Remediation Status</label>
            <select
              value={markModal.status}
              onChange={(e) => setMarkModal((m) => ({ ...m, status: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg border border-slate-300"
            >
              <option value="OPEN">Open</option>
              <option value="IN_PROGRESS">In Progress</option>
              <option value="FIXED_PENDING_VERIFICATION">Fixed — Pending Admin Rerun</option>
              <option value="CLOSED">Closed</option>
            </select>
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Fix Details / Ticket Reference (optional)</label>
            <textarea
              rows={3}
              value={noteDraft}
              onChange={(e) => setNoteDraft(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-slate-300"
              placeholder="e.g., Revoked 0.0.0.0/0 rule on sg-0ab9... via Terraform PR #142"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setMarkModal({ open: false, status: 'FIXED_PENDING_VERIFICATION', targetItems: [] })} className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold">Save Status</button>
          </div>
        </form>
      </Modal>

      {/* Raise Validation Request Modal */}
      <Modal
        open={reqModal.open}
        title="Raise Validation Re-Scan Request to Admin"
        subtitle="Admin will rerun the selected account scan and notify you with Verified Fixed vs Still Failing results."
        onClose={() => setReqModal({ open: false, accountDbId: '', note: '' })}
        maxWidth="max-w-lg"
      >
        <form onSubmit={submitValidationRequest} className="space-y-4 text-xs">
          {pendingAccounts.length === 0 && (
            <div className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-800 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>Tip: First mark fixed vulnerabilities as <strong>Fixed — Pending Admin Rerun</strong> in the table below.</span>
            </div>
          )}
          <div>
            <label className="block font-bold text-slate-700 mb-1">Target AWS Account <span className="text-red-500">*</span></label>
            <select
              required
              value={reqModal.accountDbId}
              onChange={(e) => setReqModal((r) => ({ ...r, accountDbId: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg border border-slate-300"
            >
              <option value="">Choose account...</option>
              {pendingAccounts.map((pa) => (
                <option key={pa.id} value={pa.id}>
                  {pa.label} — {pa.count} item(s) marked fixed
                </option>
              ))}
              {accounts
                .filter((a) => !pendingAccounts.some((p) => p.id === a.id))
                .map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.client_name} — {a.account_name} ({a.account_id})
                  </option>
                ))}
            </select>
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Message for Admin</label>
            <textarea
              rows={3}
              value={reqModal.note}
              onChange={(e) => setReqModal((r) => ({ ...r, note: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg border border-slate-300"
              placeholder="e.g., All Critical SG & IAM MFA fixes are deployed. Please rerun scan to verify."
            />
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setReqModal({ open: false, accountDbId: '', note: '' })} className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold">Cancel</button>
            <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-600 text-slate-950 font-extrabold">
              <Send className="w-3.5 h-3.5" /> Send Request to Admin
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
