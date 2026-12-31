import React, { useState, useEffect, useMemo } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from 'recharts';
import {
  ShieldAlert,
  Building2,
  Server,
  CalendarClock,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  Download,
  FileSpreadsheet,
  FileCode2,
  Layers,
  Search,
  RefreshCw,
} from 'lucide-react';
import { apiFetch, buildDownloadUrl, formatDate } from '../lib/api.js';
import { AuthBadge, AccountModeBadge, ScorePill } from './ui.jsx';

export default function SummaryDashboard({ onNotify, onOpenPreview }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [clientFilter, setClientFilter] = useState('ALL');
  const [modeFilter, setModeFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('critical');
  const [sortDir, setSortDir] = useState('desc');

  const load = async () => {
    setLoading(true);
    try {
      const res = await apiFetch('/api/dashboard/summary');
      setData(res);
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const toggleSort = (col) => {
    if (sortBy === col) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(col);
      setSortDir(['client_name', 'account_name'].includes(col) ? 'asc' : 'desc');
    }
  };

  const renderSortIcon = (col) => {
    if (sortBy !== col) return <ArrowUpDown className="w-3 h-3 text-slate-400" />;
    return sortDir === 'asc' ? <ArrowUp className="w-3 h-3 text-indigo-600" /> : <ArrowDown className="w-3 h-3 text-indigo-600" />;
  };

  const filteredRows = useMemo(() => {
    if (!data) return [];
    const q = search.trim().toLowerCase();
    return data.accounts
      .filter((a) => {
        if (clientFilter !== 'ALL' && a.client_id !== clientFilter) return false;
        if (modeFilter !== 'ALL' && a.client_account_mode !== modeFilter) return false;
        if (!q) return true;
        return (
          a.client_name.toLowerCase().includes(q) ||
          a.account_name.toLowerCase().includes(q) ||
          a.account_id.toLowerCase().includes(q) ||
          a.auth_method.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        let va = a[sortBy];
        let vb = b[sortBy];
        if (typeof va === 'string' || typeof vb === 'string') {
          va = String(va || '').toLowerCase();
          vb = String(vb || '').toLowerCase();
          return sortDir === 'asc' ? va.localeCompare(vb) : vb.localeCompare(va);
        }
        return sortDir === 'asc' ? (va || 0) - (vb || 0) : (vb || 0) - (va || 0);
      });
  }, [data, search, clientFilter, modeFilter, sortBy, sortDir]);

  const chartData = useMemo(() => {
    if (!data) return [];
    return data.critical_chart_data
      .filter((a) => (clientFilter === 'ALL' ? true : a.client_id === clientFilter))
      .map((a) => ({
        ...a,
        shortLabel: `${a.client_name} / ${a.account_name}`,
      }));
  }, [data, clientFilter]);

  if (loading && !data) {
    return <div className="p-10 text-center text-sm text-slate-500">Loading security summary...</div>;
  }

  const kpis = data?.kpis || {};
  const maxCrit = Math.max(1, ...chartData.map((d) => d.critical));

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-gradient-to-r from-slate-950 via-indigo-950 to-slate-900 rounded-2xl p-6 text-white flex flex-wrap items-center justify-between gap-4 shadow-sm">
        <div>
          <h1 className="text-xl font-extrabold tracking-tight">Security Posture Summary Dashboard</h1>
          <p className="text-xs text-slate-300 mt-1">
            Critical vulnerability breakdown across all clients &amp; AWS accounts with instant sortable drilldown and report exports
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={load}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-white/10 hover:bg-white/20 text-xs font-semibold border border-white/15 transition"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="bg-white rounded-xl border border-slate-200 p-4 border-t-4 border-t-indigo-600 shadow-xs">
          <div className="flex items-center justify-between text-[11px] font-bold uppercase text-slate-500">
            <span>Clients</span>
            <Building2 className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="text-2xl font-extrabold text-slate-900 mt-1">{kpis.total_clients || 0}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {kpis.multi_account_clients || 0} multi · {kpis.single_account_clients || 0} single
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-4 border-t-4 border-t-blue-600 shadow-xs">
          <div className="flex items-center justify-between text-[11px] font-bold uppercase text-slate-500">
            <span>AWS Accounts</span>
            <Server className="w-4 h-4 text-blue-500" />
          </div>
          <div className="text-2xl font-extrabold text-slate-900 mt-1">{kpis.total_accounts || 0}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">{(kpis.total_findings || 0).toLocaleString()} total findings</div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-4 border-t-4 border-t-red-600 shadow-xs">
          <div className="flex items-center justify-between text-[11px] font-bold uppercase text-slate-500">
            <span>Critical Vulns</span>
            <ShieldAlert className="w-4 h-4 text-red-500" />
          </div>
          <div className="text-2xl font-extrabold text-red-600 mt-1">{(kpis.total_critical || 0).toLocaleString()}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">{(kpis.total_high || 0).toLocaleString()} High findings</div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-4 border-t-4 border-t-emerald-600 shadow-xs">
          <div className="flex items-center justify-between text-[11px] font-bold uppercase text-slate-500">
            <span>Avg Security Score</span>
          </div>
          <div className={`text-2xl font-extrabold mt-1 ${(kpis.avg_score || 0) >= 85 ? 'text-emerald-600' : (kpis.avg_score || 0) >= 60 ? 'text-orange-600' : 'text-red-600'}`}>
            {kpis.avg_score || 0}%
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Resources clear of High/Critical</div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-4 border-t-4 border-t-amber-500 shadow-xs">
          <div className="flex items-center justify-between text-[11px] font-bold uppercase text-slate-500">
            <span>Active Schedules</span>
            <CalendarClock className="w-4 h-4 text-amber-500" />
          </div>
          <div className="text-2xl font-extrabold text-slate-900 mt-1">{kpis.active_schedules || 0}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">Automated Shellkode Security Audit cron jobs</div>
        </div>
      </div>

      {/* Critical Vulnerabilities Bar Chart (Client + Account Name) */}
      <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="text-sm font-bold text-slate-900">Critical Vulnerabilities by Client &amp; Account</h2>
            <p className="text-xs text-slate-500">Highest-severity accounts are highlighted in deep crimson. Click a bar to filter by client.</p>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <select
              value={clientFilter}
              onChange={(e) => setClientFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="ALL">All Clients</option>
              {(data?.accessible_clients || []).map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.account_mode === 'SINGLE' ? 'Single' : 'Multi'})
                </option>
              ))}
            </select>
            {clientFilter !== 'ALL' && (
              <button
                onClick={() => setClientFilter('ALL')}
                className="text-xs font-semibold text-indigo-600 hover:text-indigo-800 px-2 py-1"
              >
                Reset
              </button>
            )}
          </div>
        </div>

        <div className="h-[300px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} margin={{ top: 10, right: 16, left: 0, bottom: 60 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
              <XAxis
                dataKey="shortLabel"
                tick={{ fontSize: 10, fill: '#475569' }}
                angle={-25}
                textAnchor="end"
                interval={0}
                height={70}
              />
              <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#475569' }} />
              <Tooltip
                contentStyle={{ borderRadius: '10px', border: '1px solid #e2e8f0', fontSize: '12px' }}
                formatter={(val, name) => [val, name === 'critical' ? 'Critical Vulnerabilities' : name]}
                labelFormatter={(label, payload) => {
                  const item = payload?.[0]?.payload;
                  return item ? `${item.client_name} — ${item.account_name} (${item.account_id})` : label;
                }}
              />
              <Bar
                dataKey="critical"
                name="critical"
                radius={[6, 6, 0, 0]}
                onClick={(entry) => {
                  if (entry?.client_id) {
                    setClientFilter((cur) => (cur === entry.client_id ? 'ALL' : entry.client_id));
                  }
                }}
                style={{ cursor: 'pointer' }}
              >
                {chartData.map((entry, i) => (
                  <Cell
                    key={entry.id || i}
                    fill={entry.critical === maxCrit && entry.critical > 0 ? '#b91c1c' : entry.critical >= 4 ? '#dc2626' : entry.critical > 0 ? '#f97316' : '#22c55e'}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Sortable Account Vulnerability List */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 bg-slate-50/60">
          <div>
            <h2 className="text-sm font-bold text-slate-900">Account Vulnerabilities (Sortable List)</h2>
            <p className="text-xs text-slate-500">Click any column header to sort vulnerabilities and download XLSX / HTML reports.</p>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 text-[11px] font-bold">
              {['ALL', 'MULTI', 'SINGLE'].map((m) => (
                <button
                  key={m}
                  onClick={() => setModeFilter(m)}
                  className={`px-2.5 py-1 rounded-md transition ${modeFilter === m ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-100'}`}
                >
                  {m === 'ALL' ? 'All Modes' : m === 'MULTI' ? 'Multi-Account' : 'Single-Account'}
                </button>
              ))}
            </div>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search client or account..."
                className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 bg-white focus:outline-none focus:border-indigo-500 w-52"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-100/80 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-3">
                  <button onClick={() => toggleSort('client_name')} className="inline-flex items-center gap-1 hover:text-slate-900">
                    Client {renderSortIcon('client_name')}
                  </button>
                </th>
                <th className="px-4 py-3">
                  <button onClick={() => toggleSort('account_name')} className="inline-flex items-center gap-1 hover:text-slate-900">
                    Account {renderSortIcon('account_name')}
                  </button>
                </th>
                <th className="px-4 py-3">Auth Method</th>
                <th className="px-4 py-3 text-right">
                  <button onClick={() => toggleSort('critical')} className="inline-flex items-center gap-1 hover:text-red-700 ml-auto">
                    Critical {renderSortIcon('critical')}
                  </button>
                </th>
                <th className="px-4 py-3 text-right">
                  <button onClick={() => toggleSort('high')} className="inline-flex items-center gap-1 hover:text-orange-700 ml-auto">
                    High {renderSortIcon('high')}
                  </button>
                </th>
                <th className="px-4 py-3 text-right">
                  <button onClick={() => toggleSort('medium')} className="inline-flex items-center gap-1 hover:text-amber-700 ml-auto">
                    Medium {renderSortIcon('medium')}
                  </button>
                </th>
                <th className="px-4 py-3 text-right">
                  <button onClick={() => toggleSort('low')} className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto">
                    Low {renderSortIcon('low')}
                  </button>
                </th>
                <th className="px-4 py-3 text-right">
                  <button onClick={() => toggleSort('total')} className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto">
                    Total {renderSortIcon('total')}
                  </button>
                </th>
                <th className="px-4 py-3 text-center">
                  <button onClick={() => toggleSort('score')} className="inline-flex items-center gap-1 hover:text-slate-900">
                    Score {renderSortIcon('score')}
                  </button>
                </th>
                <th className="px-4 py-3">Last Scan</th>
                <th className="px-4 py-3 text-right">Reports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {filteredRows.length === 0 ? (
                <tr>
                  <td colSpan="11" className="px-4 py-8 text-center text-slate-400">
                    No accounts match your filter criteria.
                  </td>
                </tr>
              ) : (
                filteredRows.map((a) => (
                  <tr key={a.id} className="hover:bg-indigo-50/30 transition">
                    <td className="px-4 py-3">
                      <div className="font-bold text-slate-900">{a.client_name}</div>
                      <div className="mt-0.5">
                        <AccountModeBadge mode={a.client_account_mode} />
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-semibold text-slate-800">{a.account_name}</div>
                      <div className="font-mono text-[11px] text-slate-500">{a.account_id}</div>
                    </td>
                    <td className="px-4 py-3">
                      <AuthBadge method={a.auth_method} />
                    </td>
                    <td className="px-4 py-3 text-right font-extrabold text-red-600">{a.critical}</td>
                    <td className="px-4 py-3 text-right font-bold text-orange-600">{a.high}</td>
                    <td className="px-4 py-3 text-right font-semibold text-amber-600">{a.medium}</td>
                    <td className="px-4 py-3 text-right text-slate-600">{a.low}</td>
                    <td className="px-4 py-3 text-right font-bold text-slate-900">{a.total}</td>
                    <td className="px-4 py-3 text-center">
                      <ScorePill score={a.score} />
                    </td>
                    <td className="px-4 py-3 text-[11px] text-slate-500 whitespace-nowrap">{formatDate(a.last_scan_at)}</td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1">
                        {a.xlsx_available && (
                          <a
                            href={buildDownloadUrl(`/api/reports/download/scan/${a.last_scan_id}/xlsx`)}
                            title="Download XLSX Report"
                            className="p-1.5 rounded-lg border border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100 transition"
                          >
                            <FileSpreadsheet className="w-3.5 h-3.5" />
                          </a>
                        )}
                        {a.html_available && (
                          <button
                            onClick={() =>
                              onOpenPreview(
                                `${a.client_name} — ${a.account_name} (${a.account_id})`,
                                buildDownloadUrl(`/api/reports/download/scan/${a.last_scan_id}/html`, true),
                                buildDownloadUrl(`/api/reports/download/scan/${a.last_scan_id}/html`)
                              )
                            }
                            title="Preview / Download Account HTML Report"
                            className="p-1.5 rounded-lg border border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100 transition"
                          >
                            <FileCode2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                        {a.client_account_mode === 'MULTI' && a.consolidated_html_available && (
                          <button
                            onClick={() =>
                              onOpenPreview(
                                `${a.client_name} — Consolidated Multi-Account Report`,
                                buildDownloadUrl(`/api/reports/download/client/${a.client_id}/consolidated`, true),
                                buildDownloadUrl(`/api/reports/download/client/${a.client_id}/consolidated`)
                              )
                            }
                            title="Preview / Download Consolidated Client HTML Report"
                            className="p-1.5 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-700 hover:bg-indigo-100 transition"
                          >
                            <Layers className="w-3.5 h-3.5" />
                          </button>
                        )}
                        {!a.xlsx_available && !a.html_available && (
                          <span className="inline-flex items-center gap-1 text-[10px] text-slate-400">
                            <Download className="w-3 h-3" /> Pending
                          </span>
                        )}
                      </div>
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
