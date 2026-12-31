import React, { useState, useEffect, useMemo } from 'react';
import {
  History,
  GitCompare,
  BarChart3,
  PieChart as PieChartIcon,
  RefreshCw,
  Search,
  CheckCircle2,
  PlusCircle,
  MinusCircle,
  ArrowRight,
  Clock,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  Cell,
  PieChart,
  Pie,
  Legend,
} from 'recharts';
import { apiFetch, formatDate } from '../lib/api.js';
import { AccountModeBadge, StatusBadge, ScorePill, formatDuration } from './ui.jsx';

const DIFF_BADGE = {
  NEW: { label: 'New', cls: 'bg-red-50 text-red-700 border-red-200', icon: PlusCircle },
  UNCHANGED: { label: 'Unchanged', cls: 'bg-slate-100 text-slate-700 border-slate-300', icon: MinusCircle },
  RESOLVED: { label: 'Resolved', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200', icon: CheckCircle2 },
};

const SEV_CLS = {
  CRITICAL: 'bg-red-50 text-red-700 border-red-200',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
  MEDIUM: 'bg-amber-50 text-amber-700 border-amber-200',
  LOW: 'bg-blue-50 text-blue-700 border-blue-200',
};

export default function ReportHistoryDashboard({ onNotify }) {
  const [data, setData] = useState({ client_summary: [], clients: [], accounts: [], reports: [] });
  const [loading, setLoading] = useState(true);

  const [clientFilter, setClientFilter] = useState('ALL');
  const [accountFilter, setAccountFilter] = useState('ALL');
  const [triggerFilter, setTriggerFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');

  const [selectedScanId, setSelectedScanId] = useState('');
  const [baselineScanId, setBaselineScanId] = useState('');
  const [comparison, setComparison] = useState(null);
  const [comparing, setComparing] = useState(false);
  const [chartType, setChartType] = useState('BAR'); // 'BAR' | 'PIE'
  const [diffTab, setDiffTab] = useState('ALL'); // 'ALL' | 'NEW' | 'UNCHANGED' | 'RESOLVED'
  const [diffSearch, setDiffSearch] = useState('');

  const loadHistory = async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams({
        client_id: clientFilter,
        account_db_id: accountFilter,
        trigger_type: triggerFilter,
        status: statusFilter,
      });
      const res = await apiFetch(`/api/reports/history?${qs.toString()}`);
      setData(res);
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHistory();
  }, [clientFilter, accountFilter, triggerFilter, statusFilter]);

  const filteredAccounts = useMemo(
    () => (clientFilter === 'ALL' ? data.accounts : data.accounts.filter((a) => a.client_id === clientFilter)),
    [data.accounts, clientFilter]
  );

  const runCompare = async (scanId, prevId = '') => {
    if (!scanId) return;
    setSelectedScanId(scanId);
    setBaselineScanId(prevId);
    setComparing(true);
    try {
      const qs = new URLSearchParams({ scan_id: scanId });
      if (prevId) qs.set('previous_scan_id', prevId);
      const res = await apiFetch(`/api/reports/history/compare?${qs.toString()}`);
      setComparison(res);
      setBaselineScanId(res.previous_scan?.id || '');
      setDiffTab('ALL');
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setComparing(false);
    }
  };

  const diffRows = useMemo(() => {
    if (!comparison) return [];
    let list = [];
    if (diffTab === 'ALL' || diffTab === 'NEW') list = list.concat(comparison.new_findings || []);
    if (diffTab === 'ALL' || diffTab === 'RESOLVED') list = list.concat(comparison.resolved_findings || []);
    if (diffTab === 'ALL' || diffTab === 'UNCHANGED') list = list.concat(comparison.unchanged_findings || []);
    const q = diffSearch.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (f) =>
        String(f.check_title || '').toLowerCase().includes(q) ||
        String(f.service_name || '').toLowerCase().includes(q) ||
        String(f.resource_uid || '').toLowerCase().includes(q) ||
        String(f.region || '').toLowerCase().includes(q)
    );
  }, [comparison, diffTab, diffSearch]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-xs flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-extrabold text-slate-900 flex items-center gap-2">
            <History className="w-5 h-5 text-indigo-600" />
            Report History &amp; Comparison Dashboard
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Track total reports generated per client, execution durations, trigger types, and compare any report against its previous scan to spot New, Unchanged, and Resolved findings.
          </p>
        </div>
        <button
          onClick={loadHistory}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-xs font-semibold"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Per-Client Total Reports Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {data.client_summary.map((cs) => {
          const active = clientFilter === cs.client_id;
          return (
            <button
              key={cs.client_id}
              onClick={() => {
                setClientFilter(active ? 'ALL' : cs.client_id);
                setAccountFilter('ALL');
              }}
              className={`text-left bg-white rounded-xl border p-4 transition shadow-xs ${
                active ? 'border-indigo-500 ring-2 ring-indigo-500/20' : 'border-slate-200 hover:border-slate-300'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="font-bold text-slate-900 text-sm truncate">{cs.client_name}</div>
                <AccountModeBadge mode={cs.account_mode} />
              </div>
              <div className="text-2xl font-extrabold text-indigo-600 mt-2">{cs.total_reports}</div>
              <div className="text-[11px] text-slate-500">
                Total Report{cs.total_reports === 1 ? '' : 's'} Generated · {cs.completed_reports} completed
                {cs.failed_reports > 0 ? ` · ${cs.failed_reports} failed` : ''}
              </div>
              <div className="text-[10px] text-slate-400 mt-1">
                Last: {formatDate(cs.last_report_at)}
              </div>
            </button>
          );
        })}
      </div>

      {/* Comparison Panel */}
      {(comparison || comparing) && (
        <div className="bg-white rounded-xl border border-indigo-200 shadow-sm overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 bg-slate-50/70 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-extrabold text-slate-900 flex items-center gap-2">
                <GitCompare className="w-4 h-4 text-indigo-600" />
                {comparing ? 'Comparing Reports...' : `Comparison: ${comparison.client_name} — ${comparison.account_name} (${comparison.account_id})`}
              </h2>
              {comparison && (
                <div className="text-[11px] text-slate-500 mt-1 flex items-center gap-1.5 flex-wrap">
                  <span>Baseline:</span>
                  <select
                    value={baselineScanId}
                    onChange={(e) => runCompare(comparison.current_scan.id, e.target.value)}
                    className="px-2 py-1 text-[11px] font-semibold rounded border border-slate-300 bg-white"
                  >
                    <option value="">(None — show all as New)</option>
                    {(comparison.available_baselines || []).map((b) => (
                      <option key={b.id} value={b.id}>
                        {b.id} ({formatDate(b.completed_at || b.started_at)} · {b.total_findings} findings)
                      </option>
                    ))}
                  </select>
                  <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                  <span className="font-mono font-bold text-slate-800">
                    {comparison.current_scan.id} ({formatDate(comparison.current_scan.completed_at || comparison.current_scan.started_at)})
                  </span>
                </div>
              )}
            </div>

            {comparison && (
              <div className="flex items-center gap-2">
                <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 text-[11px] font-bold">
                  <button
                    onClick={() => setChartType('BAR')}
                    className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md ${chartType === 'BAR' ? 'bg-slate-900 dark:bg-indigo-600 text-white' : 'text-slate-600'}`}
                  >
                    <BarChart3 className="w-3.5 h-3.5" /> Bar
                  </button>
                  <button
                    onClick={() => setChartType('PIE')}
                    className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md ${chartType === 'PIE' ? 'bg-slate-900 dark:bg-indigo-600 text-white' : 'text-slate-600'}`}
                  >
                    <PieChartIcon className="w-3.5 h-3.5" /> Pie
                  </button>
                </div>
                <button
                  onClick={() => { setComparison(null); setSelectedScanId(''); }}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs font-semibold hover:bg-slate-100"
                >
                  Close
                </button>
              </div>
            )}
          </div>

          {comparison && (
            <div className="p-5 space-y-5">
              {/* KPI + Chart Grid */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
                <div className="lg:col-span-5 grid grid-cols-2 gap-3">
                  <div className="p-3.5 rounded-xl border border-red-200 bg-red-50/70">
                    <div className="text-[10px] font-bold uppercase text-red-700">New Findings</div>
                    <div className="text-2xl font-extrabold text-red-600 mt-0.5">{comparison.summary.new_count}</div>
                  </div>
                  <div className="p-3.5 rounded-xl border border-slate-200 bg-slate-50">
                    <div className="text-[10px] font-bold uppercase text-slate-600">Unchanged</div>
                    <div className="text-2xl font-extrabold text-slate-700 mt-0.5">{comparison.summary.unchanged_count}</div>
                  </div>
                  <div className="p-3.5 rounded-xl border border-emerald-200 bg-emerald-50/70">
                    <div className="text-[10px] font-bold uppercase text-emerald-700">Resolved Findings</div>
                    <div className="text-2xl font-extrabold text-emerald-600 mt-0.5">{comparison.summary.resolved_count}</div>
                  </div>
                  <div className="p-3.5 rounded-xl border border-indigo-200 bg-indigo-50/70">
                    <div className="text-[10px] font-bold uppercase text-indigo-700">Net Change</div>
                    <div className="text-2xl font-extrabold text-indigo-700 mt-0.5">
                      {comparison.summary.net_delta > 0 ? `+${comparison.summary.net_delta}` : comparison.summary.net_delta}
                    </div>
                  </div>
                </div>

                <div className="lg:col-span-7 h-56">
                  <ResponsiveContainer width="100%" height="100%">
                    {chartType === 'BAR' ? (
                      <BarChart data={comparison.chart_data} margin={{ top: 10, right: 20, left: 0, bottom: 5 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                        <XAxis dataKey="name" tick={{ fontSize: 12, fontWeight: 700 }} />
                        <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                        <Tooltip />
                        <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={72}>
                          {comparison.chart_data.map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Bar>
                      </BarChart>
                    ) : (
                      <PieChart>
                        <Pie
                          data={comparison.chart_data.filter((d) => d.count > 0)}
                          dataKey="count"
                          nameKey="name"
                          cx="50%"
                          cy="50%"
                          outerRadius={80}
                          label={({ name, value }) => `${name}: ${value}`}
                        >
                          {comparison.chart_data.filter((d) => d.count > 0).map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip />
                        <Legend />
                      </PieChart>
                    )}
                  </ResponsiveContainer>
                </div>
              </div>

              {/* Filter Tabs & Search */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-200">
                <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 text-[11px] font-bold">
                  {[
                    { id: 'ALL', label: `All (${comparison.summary.new_count + comparison.summary.unchanged_count + comparison.summary.resolved_count})` },
                    { id: 'NEW', label: `New (${comparison.summary.new_count})` },
                    { id: 'RESOLVED', label: `Resolved (${comparison.summary.resolved_count})` },
                    { id: 'UNCHANGED', label: `Unchanged (${comparison.summary.unchanged_count})` },
                  ].map((t) => (
                    <button
                      key={t.id}
                      onClick={() => setDiffTab(t.id)}
                      className={`px-2.5 py-1 rounded-md ${diffTab === t.id ? 'bg-slate-900 dark:bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'}`}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
                  <input
                    value={diffSearch}
                    onChange={(e) => setDiffSearch(e.target.value)}
                    placeholder="Search findings..."
                    className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 w-56"
                  />
                </div>
              </div>

              {/* Diff Findings Table */}
              <div className="overflow-x-auto border border-slate-200 rounded-xl">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-100/80 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                      <th className="px-4 py-2.5">Change</th>
                      <th className="px-4 py-2.5">Severity</th>
                      <th className="px-4 py-2.5">Service</th>
                      <th className="px-4 py-2.5">Finding &amp; Resource</th>
                      <th className="px-4 py-2.5">Region</th>
                      <th className="px-4 py-2.5">First Resolved In Report</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {diffRows.length === 0 ? (
                      <tr><td colSpan="6" className="px-4 py-6 text-center text-slate-400">No findings in this category.</td></tr>
                    ) : (
                      diffRows.slice(0, 200).map((f) => {
                        const meta = DIFF_BADGE[f.diff_status] || DIFF_BADGE.UNCHANGED;
                        const Icon = meta.icon;
                        return (
                          <tr key={`${f.diff_status}_${f.finding_key}`} className="hover:bg-slate-50">
                            <td className="px-4 py-2.5">
                              <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold border ${meta.cls}`}>
                                <Icon className="w-3 h-3" /> {meta.label}
                              </span>
                            </td>
                            <td className="px-4 py-2.5">
                              <span className={`px-2 py-0.5 rounded text-[10px] font-extrabold border ${SEV_CLS[f.severity] || SEV_CLS.LOW}`}>
                                {f.severity}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 font-mono uppercase text-[11px] font-semibold">{f.service_name}</td>
                            <td className="px-4 py-2.5 max-w-md">
                              <div className="font-semibold text-slate-900">{f.check_title}</div>
                              <div className="text-[11px] font-mono text-slate-500 mt-0.5">{f.resource_name || f.resource_uid}</div>
                            </td>
                            <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600">{f.region}</td>
                            <td className="px-4 py-2.5 text-[11px]">
                              {f.diff_status === 'RESOLVED' ? (
                                <div>
                                  <div className="font-mono font-bold text-emerald-700">{f.first_resolved_scan_id}</div>
                                  <div className="text-[10px] text-slate-500">{formatDate(f.first_resolved_at)}</div>
                                </div>
                              ) : (
                                <span className="text-slate-400">—</span>
                              )}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
              {diffRows.length > 200 && (
                <div className="text-[11px] text-slate-500">Showing first 200 of {diffRows.length} findings. Use search or filter tabs to narrow down.</div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Report History Table */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 bg-slate-50/70 flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <Clock className="w-4 h-4 text-indigo-600" />
            Generated Report History ({data.reports.length})
          </h2>
          <div className="flex items-center gap-2 flex-wrap">
            <select
              value={clientFilter}
              onChange={(e) => { setClientFilter(e.target.value); setAccountFilter('ALL'); }}
              className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="ALL">All Clients</option>
              {data.clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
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
              value={triggerFilter}
              onChange={(e) => setTriggerFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="ALL">All Triggers</option>
              <option value="MANUAL">Manual</option>
              <option value="SCHEDULED">Scheduled</option>
              <option value="CSV_IMPORT">CSV Import</option>
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="ALL">All Statuses</option>
              <option value="COMPLETED">Completed</option>
              <option value="FAILED">Failed</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/80 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-3">Client / Account</th>
                <th className="px-4 py-3">Trigger Type</th>
                <th className="px-4 py-3">Start Time</th>
                <th className="px-4 py-3">End Time</th>
                <th className="px-4 py-3">Duration</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">C / H / M / L</th>
                <th className="px-4 py-3 text-center">Score</th>
                <th className="px-4 py-3 text-right">Compare</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {loading && data.reports.length === 0 ? (
                <tr><td colSpan="9" className="px-4 py-8 text-center text-slate-400">Loading report history...</td></tr>
              ) : data.reports.length === 0 ? (
                <tr><td colSpan="9" className="px-4 py-8 text-center text-slate-400">No reports found matching these filters.</td></tr>
              ) : (
                data.reports.map((r) => (
                  <tr key={r.id} className={`hover:bg-slate-50 ${selectedScanId === r.id ? 'bg-indigo-50/40' : ''}`}>
                    <td className="px-4 py-3">
                      <div className="font-bold text-slate-900">{r.client_name}</div>
                      <div className="text-[11px] text-slate-500">{r.account_name} · <span className="font-mono">{r.account_id}</span></div>
                      <div className="text-[10px] font-mono text-slate-400">{r.id}</div>
                    </td>
                    <td className="px-4 py-3">
                      <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-[10px] font-bold">
                        {r.trigger_type}
                      </span>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap text-slate-600">{formatDate(r.started_at)}</td>
                    <td className="px-4 py-3 whitespace-nowrap text-slate-600">{formatDate(r.completed_at)}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-700 whitespace-nowrap">{formatDuration(r.duration_seconds)}</td>
                    <td className="px-4 py-3"><StatusBadge status={r.status} /></td>
                    <td className="px-4 py-3 text-right font-mono">
                      <span className="text-red-600 font-bold">{r.critical_count}</span> /{' '}
                      <span className="text-orange-600 font-bold">{r.high_count}</span> /{' '}
                      <span className="text-amber-600">{r.medium_count}</span> /{' '}
                      <span className="text-slate-500">{r.low_count}</span>
                    </td>
                    <td className="px-4 py-3 text-center">
                      {r.status === 'COMPLETED' ? <ScorePill score={r.security_score} /> : <span className="text-slate-400">—</span>}
                    </td>
                    <td className="px-4 py-3 text-right">
                      {r.status === 'COMPLETED' ? (
                        <button
                          onClick={() => runCompare(r.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-bold"
                        >
                          <GitCompare className="w-3 h-3" /> Compare
                        </button>
                      ) : (
                        <span className="text-[10px] text-slate-400">—</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
