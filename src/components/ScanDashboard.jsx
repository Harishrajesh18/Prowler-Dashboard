import React, { useState, useEffect, useMemo } from 'react';
import {
  Play,
  Upload,
  FileSpreadsheet,
  FileCode2,
  Layers,
  CheckSquare,
  Square,
  RefreshCw,
  Terminal,
  MailCheck,
  Search,
} from 'lucide-react';
import { apiFetch, buildDownloadUrl, formatDate } from '../lib/api.js';
import { AuthBadge, AccountModeBadge, StatusBadge, RegionMultiPicker, Modal } from './ui.jsx';

export default function ScanDashboard({ user, regions, prowlerStatus, onNotify, onOpenPreview }) {
  const prowlerInstalled = Boolean(prowlerStatus?.installed);
  const [accounts, setAccounts] = useState([]);
  const [clients, setClients] = useState([]);
  const [batches, setBatches] = useState([]);
  const [queueStatus, setQueueStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [scanningIds, setScanningIds] = useState(new Set());
  const [selectedIds, setSelectedIds] = useState(new Set());
  const [clientFilter, setClientFilter] = useState('ALL');
  const [modeToggle, setModeToggle] = useState('ALL');
  const [search, setSearch] = useState('');
  const [scanMode, setScanMode] = useState('AUTO');
  const [csvModal, setCsvModal] = useState({ open: false, account: null });
  const [csvFile, setCsvFile] = useState(null);
  const [uploadingCsv, setUploadingCsv] = useState(false);
  const [logModal, setLogModal] = useState({ open: false, batch: null, scans: [] });

  const canScan = user.role === 'ADMIN' || user.role === 'ANALYST';
  const isViewer = user.role === 'VIEWER';
  const brandSafeText = (txt) => (isViewer ? String(txt || '').replace(/prowler/gi, 'Shellkode Security Audit') : txt);

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const [accRes, cliRes, scanRes] = await Promise.all([
        apiFetch('/api/accounts'),
        apiFetch('/api/clients'),
        apiFetch('/api/scans'),
      ]);
      setAccounts(accRes.accounts || []);
      setClients(cliRes.clients || []);
      setBatches(scanRes.batches || []);
      setQueueStatus(scanRes.queue_status || null);
    } catch (err) {
      if (!silent) onNotify(err.message, 'error');
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  // Auto-poll every 4s while any account or batch is RUNNING or QUEUED
  const hasRunningJobs = useMemo(
    () =>
      batches.some((b) => b.status === 'RUNNING' || b.status === 'QUEUED') ||
      accounts.some((a) => a.last_scan_status === 'RUNNING' || a.last_scan_status === 'QUEUED'),
    [batches, accounts]
  );

  useEffect(() => {
    if (!hasRunningJobs) return;
    const id = setInterval(() => load(true), 4000);
    return () => clearInterval(id);
  }, [hasRunningJobs]);

  const openBatchLog = async (batch) => {
    setLogModal({ open: true, batch, scans: [] });
    try {
      const res = await apiFetch(`/api/scans/batches/${batch.id}`);
      setLogModal({ open: true, batch: res.batch, scans: res.scans || [] });
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return accounts.filter((a) => {
      if (clientFilter !== 'ALL' && a.client_id !== clientFilter) return false;
      if (modeToggle !== 'ALL' && a.client_account_mode !== modeToggle) return false;
      if (!q) return true;
      return (
        a.account_id.includes(q) ||
        a.account_name.toLowerCase().includes(q) ||
        a.client_name.toLowerCase().includes(q)
      );
    });
  }, [accounts, clientFilter, modeToggle, search]);

  const toggleSelect = (id) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (selectedIds.size === filtered.length && filtered.length > 0) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(filtered.map((a) => a.id)));
    }
  };

  const saveRegions = async (accountId, newRegions) => {
    try {
      await apiFetch(`/api/accounts/${accountId}/regions`, {
        method: 'PATCH',
        body: { regions: newRegions },
      });
      setAccounts((prev) => prev.map((a) => (a.id === accountId ? { ...a, regions: newRegions } : a)));
      onNotify(`Updated scan regions (${newRegions.length} selected).`);
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const runScan = async (accountIds, label) => {
    if (!accountIds.length) return;
    setScanningIds((prev) => new Set([...prev, ...accountIds]));
    try {
      const res = await apiFetch('/api/scans/run', {
        method: 'POST',
        body: { account_ids: accountIds, mode: scanMode, batch_name: label, send_ack_email: true },
      });
      if (res.async) {
        onNotify(res.acknowledgement || `Scan started in background for ${accountIds.length} account(s). Status & logs update live every 4s.`);
      } else {
        const ackMsg = res.batch?.ack_email_status ? ` · Ack mail: ${res.batch.ack_email_status}` : '';
        onNotify(`Completed scan for ${res.batch?.completed_accounts}/${res.batch?.total_accounts} account(s)${ackMsg}`);
      }
      setSelectedIds(new Set());
      await load(true);
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setScanningIds((prev) => {
        const next = new Set(prev);
        accountIds.forEach((id) => next.delete(id));
        return next;
      });
    }
  };

  const runClientScan = async (client) => {
    const ids = accounts.filter((a) => a.client_id === client.id && a.is_active).map((a) => a.id);
    if (!ids.length) return onNotify(`No active accounts under ${client.name}.`, 'error');
    setScanningIds((prev) => new Set([...prev, ...ids]));
    try {
      const res = await apiFetch(`/api/scans/run-client/${client.id}`, {
        method: 'POST',
        body: { mode: scanMode, send_ack_email: true },
      });
      onNotify(
        res.acknowledgement ||
          (res.async
            ? `${client.name} scan started in background (${ids.length} account(s)). Live progress updates automatically.`
            : `${client.name} scan completed (${res.batch?.completed_accounts} account(s)). Consolidated report updated!`)
      );
      await load(true);
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setScanningIds((prev) => {
        const next = new Set(prev);
        ids.forEach((id) => next.delete(id));
        return next;
      });
    }
  };

  const runAllScan = async () => {
    const ids = accounts.filter((a) => a.is_active).map((a) => a.id);
    await runScan(ids, 'All Clients Full Scan');
  };

  const handleImportCsv = async (e) => {
    e.preventDefault();
    if (!csvFile || !csvModal.account) return;
    setUploadingCsv(true);
    try {
      const fd = new FormData();
      fd.append('file', csvFile);
      fd.append('account_db_id', csvModal.account.id);
      const res = await apiFetch('/api/scans/import-csv', { method: 'POST', body: fd });
      onNotify(`Imported ${res.imported_failures} FAIL findings from CSV. XLSX & HTML reports generated!`);
      setCsvModal({ open: false, account: null });
      setCsvFile(null);
      await load();
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setUploadingCsv(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Toolbar */}
      <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-xs space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-lg font-extrabold text-slate-900">Shellkode Security Audit Scan Dashboard</h1>
            <p className="text-xs text-slate-500 mt-0.5">
              {canScan ? (
                <>
                  Select AWS regions per account with the multi-region toggle, trigger scans, or upload an existing Shellkode Security Audit CSV (<code className="px-1 py-0.5 rounded bg-slate-100 font-mono text-[11px]">input.csv</code>).
                </>
              ) : (
                'View monitored AWS accounts, scan statuses, and download Shellkode Security Audit reports.'
              )}
            </p>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            {isViewer ? (
              <div className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-bold border bg-emerald-50 border-emerald-200 text-emerald-700">
                <Terminal className="w-3.5 h-3.5" />
                Shellkode Security Audit Ready
              </div>
            ) : (
              <div
                title={prowlerStatus?.bin || 'Run setup-prowler.ps1 or use the Dockerfile'}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-bold border ${prowlerInstalled ? 'bg-emerald-50 border-emerald-200 text-emerald-700' : 'bg-amber-50 border-amber-200 text-amber-800'}`}
              >
                <Terminal className="w-3.5 h-3.5" />
                {prowlerInstalled ? `Shellkode Security Audit Ready (${prowlerStatus?.version || 'Installed'})` : 'Scan Engine Not Found (Demo / CSV Ready)'}
              </div>
            )}
            {canScan && (
              <>
                <select
                  value={scanMode}
                  onChange={(e) => setScanMode(e.target.value)}
                  className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
                  title="Scan Execution Mode"
                >
                  <option value="AUTO">Mode: Auto</option>
                  <option value="DEMO">Mode: Demo Simulation</option>
                  <option value="LIVE">Mode: Live Shellkode Security Audit</option>
                </select>
                {selectedIds.size > 0 && (
                  <button
                    onClick={() => runScan([...selectedIds], `Selected Accounts (${selectedIds.size})`)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold transition"
                  >
                    <Play className="w-3.5 h-3.5" />
                    Scan Selected ({selectedIds.size})
                  </button>
                )}
                <button
                  onClick={runAllScan}
                  disabled={scanningIds.size > 0}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold transition disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5" />
                  Scan All Clients
                </button>
              </>
            )}
          </div>
        </div>

        {/* Filter Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-100">
          <div className="flex items-center gap-2 flex-wrap">
            <select
              value={clientFilter}
              onChange={(e) => setClientFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="ALL">All Clients ({clients.length})</option>
              {clients.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.account_mode === 'SINGLE' ? 'Single' : 'Multi'})
                </option>
              ))}
            </select>
            <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 text-[11px] font-bold">
              {['ALL', 'MULTI', 'SINGLE'].map((m) => (
                <button
                  key={m}
                  onClick={() => setModeToggle(m)}
                  className={`px-2.5 py-1 rounded-md transition ${modeToggle === m ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-100'}`}
                >
                  {m === 'ALL' ? 'All' : m === 'MULTI' ? 'Multi-Account' : 'Single-Account'}
                </button>
              ))}
            </div>
            {clientFilter !== 'ALL' && canScan && (
              <button
                onClick={() => {
                  const cli = clients.find((c) => c.id === clientFilter);
                  if (cli) runClientScan(cli);
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-bold hover:bg-slate-800"
              >
                <Play className="w-3 h-3" />
                Scan Client &amp; Consolidate
              </button>
            )}
          </div>
          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search ID, name, client..."
                className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 w-52 focus:outline-none focus:border-indigo-500"
              />
            </div>
            <button onClick={load} className="p-1.5 rounded-lg border border-slate-300 hover:bg-slate-100 text-slate-600" title="Refresh">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Live Manual Trigger Queue Panel (shows pending items, position, currently processing & auto-start ack) */}
      {queueStatus && (queueStatus.manual?.active?.length > 0 || queueStatus.manual?.pending?.length > 0) && (
        <div className="bg-white rounded-xl border border-amber-200 p-4 shadow-xs space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-extrabold text-slate-900 uppercase tracking-wide">
              Manual Processing Queue ({queueStatus.manual.mode === 'PARALLEL' ? 'Parallel — Max 2 Simultaneous' : 'Queue — 1 At A Time'})
            </div>
            <div className="text-[11px] font-semibold text-slate-600">
              {queueStatus.manual.active.length} Processing · {queueStatus.manual.pending.length} Pending
            </div>
          </div>

          {queueStatus.manual.active.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[10px] uppercase font-bold text-blue-700">Currently Processing</div>
              {queueStatus.manual.active.map((job) => (
                <div key={job.batch_id} className="px-3 py-2 rounded-lg bg-blue-50 border border-blue-200 text-xs flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="font-bold text-slate-900">{job.client_names || 'Client'}</span>
                    <span className="text-slate-600"> — {job.account_names || job.name}</span>
                  </div>
                  <StatusBadge status="PROCESSING" />
                </div>
              ))}
            </div>
          )}

          {queueStatus.manual.pending.length > 0 && (
            <div className="space-y-2">
              <div className="text-[10px] uppercase font-bold text-amber-700">Pending Requests (Will Start Automatically)</div>
              {queueStatus.manual.pending.map((p) => (
                <div key={p.batch_id} className="px-3 py-2.5 rounded-lg bg-amber-50 border border-amber-200 text-xs space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-amber-200 text-amber-900 font-mono text-[10px] font-extrabold mr-2">
                        #{p.queue_position}
                      </span>
                      <span className="font-bold text-slate-900">{p.client_names || 'Client'}</span>
                      <span className="text-slate-700"> — {p.account_names || p.name}</span>
                    </div>
                    <StatusBadge status="PENDING" />
                  </div>
                  {p.currently_processing?.length > 0 && (
                    <div className="text-[11px] text-slate-600">
                      Currently processing:{' '}
                      <strong>
                        {p.currently_processing.map((cp) => `${cp.client_names} — ${cp.account_names}`).join(' | ')}
                      </strong>
                    </div>
                  )}
                  <div className="text-[11px] text-amber-800 font-semibold">{p.acknowledgement}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Main Accounts Table */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-visible">
        <div className="overflow-x-auto overflow-y-visible">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-100/80 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                {canScan && (
                  <th className="px-3 py-3 w-10">
                    <button onClick={toggleSelectAll} className="text-slate-500 hover:text-slate-900">
                      {selectedIds.size === filtered.length && filtered.length > 0 ? (
                        <CheckSquare className="w-4 h-4 text-indigo-600" />
                      ) : (
                        <Square className="w-4 h-4" />
                      )}
                    </button>
                  </th>
                )}
                <th className="px-4 py-3">Client / Mode</th>
                <th className="px-4 py-3">Account ID</th>
                <th className="px-4 py-3">Account Name</th>
                <th className="px-4 py-3">Auth Method</th>
                <th className="px-4 py-3">Regions to Scan (Multi-Select)</th>
                <th className="px-4 py-3">Last Scan</th>
                <th className="px-4 py-3 text-right">Actions &amp; Exports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {loading && accounts.length === 0 ? (
                <tr>
                  <td colSpan="8" className="px-4 py-8 text-center text-slate-400">Loading accounts...</td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan="8" className="px-4 py-8 text-center text-slate-400">No AWS accounts found. Add accounts in the Admin Portal.</td>
                </tr>
              ) : (
                filtered.map((a) => {
                  const busy = scanningIds.has(a.id) || a.last_scan_status === 'RUNNING';
                  return (
                    <tr key={a.id} className="hover:bg-slate-50/80 transition">
                      {canScan && (
                        <td className="px-3 py-3">
                          <button onClick={() => toggleSelect(a.id)} className="text-slate-500 hover:text-indigo-600">
                            {selectedIds.has(a.id) ? <CheckSquare className="w-4 h-4 text-indigo-600" /> : <Square className="w-4 h-4" />}
                          </button>
                        </td>
                      )}
                      <td className="px-4 py-3">
                        <div className="font-bold text-slate-900">{a.client_name}</div>
                        <div className="mt-0.5">
                          <AccountModeBadge mode={a.client_account_mode} />
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono font-semibold text-slate-800">{a.account_id}</td>
                      <td className="px-4 py-3">
                        <div className="font-semibold text-slate-900">{a.account_name}</div>
                        <div className="text-[11px] text-slate-500">{a.environment}</div>
                      </td>
                      <td className="px-4 py-3">
                        <AuthBadge method={a.auth_method} />
                        <div className="text-[10px] text-slate-500 mt-0.5 font-mono truncate max-w-[180px]">
                          {a.auth_method === 'IAM_USER' && (a.access_key_preview || a.iam_username)}
                          {a.auth_method === 'CENTRALIZED_IAM_USER' && (a.centralized_profile?.name || 'Central Profile')}
                          {a.auth_method === 'IAM_ROLE' && (a.role_arn || 'Role ARN')}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <RegionMultiPicker
                          regions={regions}
                          selected={a.regions}
                          compact
                          disabled={!canScan}
                          onSave={(next) => saveRegions(a.id, next)}
                        />
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge status={busy ? 'RUNNING' : a.last_scan_status} />
                        <div className="text-[10px] text-slate-500 mt-0.5">{formatDate(a.last_scan_at)}</div>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5 flex-wrap justify-end">
                          {canScan && (
                            <>
                              <button
                                disabled={busy}
                                onClick={() => runScan([a.id], `${a.client_name} — ${a.account_name}`)}
                                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-bold transition disabled:opacity-50"
                              >
                                <Play className="w-3 h-3" />
                                {busy ? 'Scanning...' : 'Scan'}
                              </button>
                              <button
                                onClick={() => setCsvModal({ open: true, account: a })}
                                title="Import Shellkode Security Audit CSV (input.csv)"
                                className="inline-flex items-center gap-1 px-2 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-slate-700 text-[11px] font-semibold"
                              >
                                <Upload className="w-3 h-3" />
                                CSV
                              </button>
                            </>
                          )}
                          {a.latest_scan?.xlsx_path && (
                            <a
                              href={buildDownloadUrl(`/api/reports/download/scan/${a.latest_scan.id}/xlsx`)}
                              title="Download XLSX"
                              className="p-1.5 rounded-lg border border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                            >
                              <FileSpreadsheet className="w-3.5 h-3.5" />
                            </a>
                          )}
                          {a.latest_scan?.html_path && (
                            <button
                              onClick={() =>
                                onOpenPreview(
                                  `${a.client_name} — ${a.account_name} HTML Report`,
                                  buildDownloadUrl(`/api/reports/download/scan/${a.latest_scan.id}/html`, true),
                                  buildDownloadUrl(`/api/reports/download/scan/${a.latest_scan.id}/html`)
                                )
                              }
                              title="Preview / Download Account HTML"
                              className="p-1.5 rounded-lg border border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100"
                            >
                              <FileCode2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                          {a.client_account_mode === 'MULTI' && a.client_consolidated_html && (
                            <button
                              onClick={() =>
                                onOpenPreview(
                                  `${a.client_name} — Consolidated Multi-Account HTML`,
                                  buildDownloadUrl(`/api/reports/download/client/${a.client_id}/consolidated`, true),
                                  buildDownloadUrl(`/api/reports/download/client/${a.client_id}/consolidated`)
                                )
                              }
                              title="Preview / Download Consolidated Client HTML"
                              className="p-1.5 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-700 hover:bg-indigo-100"
                            >
                              <Layers className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Recent Scan Batches */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50/70">
          <h2 className="text-sm font-bold text-slate-900">Recent Scan Batches &amp; Acknowledgement Status</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/60 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-2.5">Batch Name</th>
                <th className="px-4 py-2.5">Trigger</th>
                <th className="px-4 py-2.5">Progress</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Admin Ack Email</th>
                <th className="px-4 py-2.5">Triggered By</th>
                <th className="px-4 py-2.5">Started</th>
                {!isViewer && <th className="px-4 py-2.5 text-right">Log</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {batches.length === 0 ? (
                <tr><td colSpan={isViewer ? 7 : 8} className="px-4 py-6 text-center text-slate-400">No scan batches yet.</td></tr>
              ) : (
                batches.slice(0, 12).map((b) => (
                  <tr key={b.id} className="hover:bg-slate-50">
                    <td className="px-4 py-2.5">
                      <div className="font-semibold text-slate-900">{brandSafeText(b.name)}</div>
                      {b.last_error && (
                        <div className="mt-1 text-[11px] font-mono text-red-600 dark:text-red-400 break-words max-w-md">
                          {brandSafeText(b.last_error)}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2.5"><span className="px-1.5 py-0.5 rounded bg-slate-100 font-mono text-[10px] font-bold">{b.trigger_type}</span></td>
                    <td className="px-4 py-2.5">{b.completed_accounts}/{b.total_accounts}{b.failed_accounts > 0 ? ` (${b.failed_accounts} failed)` : ''}</td>
                    <td className="px-4 py-2.5"><StatusBadge status={b.status} /></td>
                    <td className="px-4 py-2.5">
                      {b.ack_email_sent ? (
                        <span className="inline-flex items-center gap-1 text-emerald-700 font-semibold text-[11px]">
                          <MailCheck className="w-3.5 h-3.5" /> {b.ack_email_status || 'SENT'}
                        </span>
                      ) : (
                        <span className="text-slate-400 text-[11px]">{b.ack_email_status || '—'}</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-slate-600">{isViewer && /prowler/i.test(b.triggered_by || '') ? 'Shellkode Security Audit' : b.triggered_by}</td>
                    <td className="px-4 py-2.5 text-slate-500 whitespace-nowrap">{formatDate(b.started_at)}</td>
                    {!isViewer && (
                      <td className="px-4 py-2.5 text-right">
                        <button
                          onClick={() => openBatchLog(b)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-[11px] font-semibold text-slate-700"
                        >
                          <Terminal className="w-3 h-3" /> Log
                        </button>
                      </td>
                    )}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live / Final Batch Log Modal */}
      <Modal
        open={logModal.open}
        title={logModal.batch ? `Scan Log — ${logModal.batch.name}` : 'Scan Log'}
        subtitle={logModal.batch ? `Status: ${logModal.batch.status} · Started: ${formatDate(logModal.batch.started_at)}` : ''}
        onClose={() => setLogModal({ open: false, batch: null, scans: [] })}
        maxWidth="max-w-3xl"
      >
        <div className="space-y-3 text-xs">
          <div className="flex justify-end">
            <button
              onClick={() => logModal.batch && openBatchLog(logModal.batch)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-300 hover:bg-slate-100 font-semibold"
            >
              <RefreshCw className="w-3 h-3" /> Refresh Log
            </button>
          </div>
          {logModal.scans?.filter((s) => s.error_message).map((s) => (
            <div key={s.id} className="p-3 rounded-lg bg-red-50 border border-red-200 text-red-800 font-mono text-[11px] whitespace-pre-wrap">
              <strong>{s.account_name} ({s.account_id}):</strong> {s.error_message}
            </div>
          ))}
          <pre className="p-3.5 rounded-xl bg-slate-950 text-emerald-300 font-mono text-[11px] leading-relaxed overflow-auto max-h-[420px] whitespace-pre-wrap border border-slate-800">
            {logModal.batch?.progress_log || 'No log lines captured for this batch yet.'}
          </pre>
        </div>
      </Modal>

      {/* Import Shellkode Security Audit CSV Modal */}
      <Modal
        open={csvModal.open}
        title="Import Shellkode Security Audit CSV Report"
        subtitle={csvModal.account ? `${csvModal.account.client_name} — ${csvModal.account.account_name} (${csvModal.account.account_id})` : ''}
        onClose={() => {
          setCsvModal({ open: false, account: null });
          setCsvFile(null);
        }}
        maxWidth="max-w-lg"
      >
        <form onSubmit={handleImportCsv} className="space-y-4">
          <p className="text-xs text-slate-600 leading-relaxed">
            Upload a Shellkode Security Audit output CSV (delimiter auto-detected: comma, semicolon, or tab). Only <strong>STATUS = FAIL</strong> rows are processed to generate the exact formatted <strong>XLSX</strong>, <strong>Single-Account HTML</strong>, and updated <strong>Consolidated Multi-Account Client HTML</strong> reports.
          </p>
          <input
            type="file"
            accept=".csv,text/csv"
            required
            onChange={(e) => setCsvFile(e.target.files?.[0] || null)}
            className="block w-full text-xs text-slate-600 file:mr-3 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-xs file:font-bold file:bg-indigo-50 file:text-indigo-700 hover:file:bg-indigo-100 border border-slate-300 rounded-lg p-1.5"
          />
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setCsvModal({ open: false, account: null })}
              className="px-3.5 py-2 text-xs font-semibold rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!csvFile || uploadingCsv}
              className="px-4 py-2 text-xs font-bold rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
            >
              {uploadingCsv ? 'Processing CSV...' : 'Import & Generate Reports'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
