import React, { useState, useMemo } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { AlertTriangle, Filter, RotateCcw } from 'lucide-react';
import { AuthBadge, AccountModeBadge, ScorePill } from '../ui.jsx';
import { formatDate } from '../../lib/api.js';

export default function AdminOverviewTab({ overview }) {
  const [clientFilter, setClientFilter] = useState('ALL');
  const [authFilter, setAuthFilter] = useState('ALL');
  const [modeFilter, setModeFilter] = useState('ALL');
  const [severityFocus, setSeverityFocus] = useState('ALL');
  const [sortBy, setSortBy] = useState('critical');

  const clientStats = overview?.client_stats || [];
  const highest = overview?.highest_risk_client;

  const filteredAccounts = useMemo(() => {
    const list = overview?.accounts || [];
    return list
      .filter((a) => {
        if (clientFilter !== 'ALL' && a.client_id !== clientFilter) return false;
        if (authFilter !== 'ALL' && a.auth_method !== authFilter) return false;
        if (modeFilter !== 'ALL' && a.client_account_mode !== modeFilter) return false;
        if (severityFocus === 'CRITICAL' && a.critical === 0) return false;
        if (severityFocus === 'HIGH' && a.high === 0) return false;
        if (severityFocus === 'MEDIUM' && a.medium === 0) return false;
        if (severityFocus === 'LOW' && a.low === 0) return false;
        return true;
      })
      .sort((a, b) => (b[sortBy] || 0) - (a[sortBy] || 0));
  }, [overview, clientFilter, authFilter, modeFilter, severityFocus, sortBy]);

  const resetFilters = () => {
    setClientFilter('ALL');
    setAuthFilter('ALL');
    setModeFilter('ALL');
    setSeverityFocus('ALL');
    setSortBy('critical');
  };

  return (
    <div className="space-y-6">
      {/* Highest Vulnerability Client Highlight Banner */}
      {highest && (
        <div className="risk-banner rounded-xl border p-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2.5 rounded-xl bg-red-600 text-white shadow-sm">
              <AlertTriangle className="w-5 h-5" />
            </div>
            <div>
              <div className="text-[11px] font-bold uppercase tracking-wide text-red-700 dark:text-red-400">Highest Vulnerability Client</div>
              <div className="text-lg font-extrabold text-slate-900 dark:text-white">
                {highest.client_name}{' '}
                <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">({highest.account_count} account{highest.account_count === 1 ? '' : 's'})</span>
              </div>
              <div className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                <strong className="text-red-700 dark:text-red-400">{highest.critical} Critical</strong> ·{' '}
                <strong className="text-orange-600 dark:text-orange-400">{highest.high} High</strong> ·{' '}
                <strong className="text-amber-600 dark:text-amber-400">{highest.medium} Medium</strong> ·{' '}
                <span>{highest.low} Low</span> · Avg Score <strong className="text-slate-900 dark:text-white">{highest.avg_score}%</strong>
              </div>
            </div>
          </div>
          <button
            onClick={() => setClientFilter(highest.client_id)}
            className="px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-bold transition"
          >
            Inspect {highest.client_name}
          </button>
        </div>
      )}

      {/* Overall Client Vulnerability Stacked Bar Chart */}
      <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-xs">
        <div className="mb-4">
          <h3 className="text-sm font-bold text-slate-900">Overall Client Vulnerability Bar Chart</h3>
          <p className="text-xs text-slate-500">
            Compares Critical, High, Medium, and Low vulnerabilities across all clients. Click any client bar to filter the table below.
          </p>
        </div>
        <div className="h-[320px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={clientStats}
              margin={{ top: 10, right: 16, left: 0, bottom: 20 }}
              onClick={(state) => {
                const payload = state?.activePayload?.[0]?.payload;
                if (payload?.client_id) {
                  setClientFilter((cur) => (cur === payload.client_id ? 'ALL' : payload.client_id));
                }
              }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
              <XAxis dataKey="client_name" tick={{ fontSize: 12, fontWeight: 700, fill: '#0f172a' }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#475569' }} />
              <Tooltip contentStyle={{ borderRadius: '10px', border: '1px solid #e2e8f0', fontSize: '12px' }} />
              <Legend wrapperStyle={{ fontSize: '12px' }} />
              <Bar dataKey="critical" name="Critical" stackId="v" fill="#dc2626" style={{ cursor: 'pointer' }} />
              <Bar dataKey="high" name="High" stackId="v" fill="#f97316" style={{ cursor: 'pointer' }} />
              <Bar dataKey="medium" name="Medium" stackId="v" fill="#eab308" style={{ cursor: 'pointer' }} />
              <Bar dataKey="low" name="Low" stackId="v" fill="#60a5fa" radius={[6, 6, 0, 0]} style={{ cursor: 'pointer' }} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Dropdown & Click-to-Filter Controls Bar below the chart */}
      <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-xs space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wide text-slate-600">
            <Filter className="w-3.5 h-3.5 text-indigo-600" />
            Filter &amp; Drilldown Controls
          </div>
          <button
            onClick={resetFilters}
            className="inline-flex items-center gap-1 text-xs font-semibold text-slate-500 hover:text-indigo-600"
          >
            <RotateCcw className="w-3 h-3" /> Reset Filters
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div>
            <label className="block text-[10px] font-bold uppercase text-slate-500 mb-1">Client Dropdown</label>
            <select
              value={clientFilter}
              onChange={(e) => setClientFilter(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="ALL">All Clients ({clientStats.length})</option>
              {clientStats.map((c) => (
                <option key={c.client_id} value={c.client_id}>
                  {c.client_name} — {c.critical}C / {c.high}H
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[10px] font-bold uppercase text-slate-500 mb-1">Auth Method Dropdown</label>
            <select
              value={authFilter}
              onChange={(e) => setAuthFilter(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="ALL">All Auth Methods</option>
              <option value="IAM_USER">IAM User</option>
              <option value="CENTRALIZED_IAM_USER">Centralized IAM User</option>
              <option value="IAM_ROLE">IAM Role</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] font-bold uppercase text-slate-500 mb-1">Account Mode Toggle</label>
            <select
              value={modeFilter}
              onChange={(e) => setModeFilter(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="ALL">Single &amp; Multi-Account</option>
              <option value="MULTI">Multi-Account Only</option>
              <option value="SINGLE">Single-Account Only</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] font-bold uppercase text-slate-500 mb-1">Sort Highest First</label>
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="critical">Critical Findings</option>
              <option value="high">High Findings</option>
              <option value="medium">Medium Findings</option>
              <option value="total">Total Findings</option>
            </select>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap pt-1">
          <span className="text-[11px] font-bold text-slate-500">Quick Severity Toggle:</span>
          {[
            { id: 'ALL', label: 'All Findings', active: 'bg-slate-900 text-white border-slate-900' },
            { id: 'CRITICAL', label: 'Has Critical', active: 'bg-red-600 text-white border-red-600' },
            { id: 'HIGH', label: 'Has High', active: 'bg-orange-600 text-white border-orange-600' },
            { id: 'MEDIUM', label: 'Has Medium', active: 'bg-amber-500 text-white border-amber-500' },
            { id: 'LOW', label: 'Has Low', active: 'bg-blue-600 text-white border-blue-600' },
          ].map((s) => (
            <button
              key={s.id}
              onClick={() => setSeverityFocus(s.id)}
              className={`px-3 py-1 rounded-full text-[11px] font-bold border transition ${
                severityFocus === s.id ? s.active : 'bg-white text-slate-600 border-slate-300 hover:bg-slate-50'
              }`}
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      {/* Filtered Account Table */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/80 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-3">Client</th>
                <th className="px-4 py-3">Account</th>
                <th className="px-4 py-3">Auth Method</th>
                <th className="px-4 py-3 text-right">Critical</th>
                <th className="px-4 py-3 text-right">High</th>
                <th className="px-4 py-3 text-right">Medium</th>
                <th className="px-4 py-3 text-right">Low</th>
                <th className="px-4 py-3 text-right">Total</th>
                <th className="px-4 py-3 text-center">Score</th>
                <th className="px-4 py-3">Last Scan</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filteredAccounts.length === 0 ? (
                <tr><td colSpan="10" className="px-4 py-8 text-center text-slate-400">No matching accounts.</td></tr>
              ) : (
                filteredAccounts.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-50">
                    <td className="px-4 py-3">
                      <div className="font-bold text-slate-900">{a.client_name}</div>
                      <AccountModeBadge mode={a.client_account_mode} />
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-semibold text-slate-800">{a.account_name}</div>
                      <div className="font-mono text-[11px] text-slate-500">{a.account_id}</div>
                    </td>
                    <td className="px-4 py-3"><AuthBadge method={a.auth_method} /></td>
                    <td className="px-4 py-3 text-right font-extrabold text-red-600">{a.critical}</td>
                    <td className="px-4 py-3 text-right font-bold text-orange-600">{a.high}</td>
                    <td className="px-4 py-3 text-right font-semibold text-amber-600">{a.medium}</td>
                    <td className="px-4 py-3 text-right text-slate-600">{a.low}</td>
                    <td className="px-4 py-3 text-right font-bold text-slate-900">{a.total}</td>
                    <td className="px-4 py-3 text-center"><ScorePill score={a.score} /></td>
                    <td className="px-4 py-3 text-[11px] text-slate-500 whitespace-nowrap">{formatDate(a.last_scan_at)}</td>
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
