import React, { useState, useEffect, useMemo } from 'react';
import { FileSpreadsheet, FileCode2, Layers, Eye, Download, Search, RefreshCw } from 'lucide-react';
import { apiFetch, buildDownloadUrl, formatDate } from '../lib/api.js';
import { AccountModeBadge, ScorePill } from './ui.jsx';

export default function ReportsHub({ onNotify, onOpenPreview }) {
  const [data, setData] = useState({ client_reports: [], scan_reports: [] });
  const [loading, setLoading] = useState(true);
  const [clientFilter, setClientFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const load = async () => {
    setLoading(true);
    try {
      const res = await apiFetch('/api/reports');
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

  const filteredScans = useMemo(() => {
    const q = search.trim().toLowerCase();
    return data.scan_reports.filter((s) => {
      if (clientFilter !== 'ALL' && s.client_id !== clientFilter) return false;
      if (!q) return true;
      return (
        s.client_name.toLowerCase().includes(q) ||
        s.account_name.toLowerCase().includes(q) ||
        s.account_id.includes(q)
      );
    });
  }, [data, clientFilter, search]);

  return (
    <div className="space-y-6">
      {/* Consolidated Client Reports */}
      <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-xs">
        <div className="flex items-center justify-between gap-3 mb-4">
          <div>
            <h1 className="text-lg font-extrabold text-slate-900">Reports &amp; Downloads Hub</h1>
            <p className="text-xs text-slate-500 mt-0.5">
              All authorized users can preview and download XLSX sheets, single-account HTML reports, and consolidated multi-account client HTML reports.
            </p>
          </div>
          <button onClick={load} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 text-xs font-semibold hover:bg-slate-50">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>

        <h2 className="text-xs font-bold uppercase tracking-wide text-slate-500 mb-3 flex items-center gap-1.5">
          <Layers className="w-3.5 h-3.5 text-indigo-600" />
          Client HTML Reports (Single-Account &amp; Multi-Account Formats)
        </h2>

        {loading && data.client_reports.length === 0 ? (
          <div className="text-xs text-slate-400 py-4">Loading reports...</div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {data.client_reports.map((c) => (
              <div key={c.id} className="rounded-xl border border-slate-200 bg-slate-50/50 p-4 flex flex-col justify-between gap-3">
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="font-bold text-slate-900 text-sm">{c.name}</div>
                    <AccountModeBadge mode={c.account_mode} />
                  </div>
                  <div className="text-xs text-slate-500 mt-1">
                    {c.account_count} AWS account{c.account_count === 1 ? '' : 's'}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    Updated: {formatDate(c.consolidated_generated_at)}
                  </div>
                </div>
                {c.consolidated_html_path ? (
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() =>
                        onOpenPreview(
                          c.account_mode === 'SINGLE'
                            ? `${c.name} — Single-Account Security Report`
                            : `${c.name} — Multi-Account Security Report`,
                          buildDownloadUrl(`/api/reports/download/client/${c.id}/consolidated`, true),
                          buildDownloadUrl(`/api/reports/download/client/${c.id}/consolidated`)
                        )
                      }
                      className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-white border border-slate-300 hover:bg-indigo-50 hover:border-indigo-300 text-xs font-semibold text-slate-800 transition"
                    >
                      <Eye className="w-3.5 h-3.5 text-indigo-600" />
                      Preview
                    </button>
                    <a
                      href={buildDownloadUrl(`/api/reports/download/client/${c.id}/consolidated`)}
                      className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold transition"
                    >
                      <Download className="w-3.5 h-3.5" />
                      {c.account_mode === 'SINGLE' ? 'Single HTML' : 'Multi HTML'}
                    </a>
                  </div>
                ) : (
                  <div className="text-[11px] text-amber-600 font-semibold">
                    {c.account_mode === 'SINGLE'
                      ? 'Run a scan to generate the single-account HTML report.'
                      : 'Run a client scan to generate the multi-account HTML report.'}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Individual Account Scan Reports */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 bg-slate-50/60">
          <h2 className="text-sm font-bold text-slate-900">Individual Account Scan Reports (XLSX &amp; HTML)</h2>
          <div className="flex items-center gap-2">
            <select
              value={clientFilter}
              onChange={(e) => setClientFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 bg-white"
            >
              <option value="ALL">All Clients</option>
              {data.client_reports.map((c) => (
                <option key={c.id} value={c.id}>{c.name}</option>
              ))}
            </select>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search account..."
                className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 w-48 focus:outline-none focus:border-indigo-500"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/80 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-3">Client</th>
                <th className="px-4 py-3">Account</th>
                <th className="px-4 py-3">Source</th>
                <th className="px-4 py-3 text-right">C / H / M / L</th>
                <th className="px-4 py-3 text-center">Score</th>
                <th className="px-4 py-3">Completed</th>
                <th className="px-4 py-3 text-right">Downloads</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filteredScans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-50">
                  <td className="px-4 py-3 font-bold text-slate-900">{s.client_name}</td>
                  <td className="px-4 py-3">
                    <div className="font-semibold text-slate-800">{s.account_name}</div>
                    <div className="font-mono text-[11px] text-slate-500">{s.account_id}</div>
                  </td>
                  <td className="px-4 py-3">
                    <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-[10px] font-bold">{s.mode}</span>
                  </td>
                  <td className="px-4 py-3 text-right font-mono">
                    <span className="text-red-600 font-bold">{s.critical_count}</span> /{' '}
                    <span className="text-orange-600 font-bold">{s.high_count}</span> /{' '}
                    <span className="text-amber-600">{s.medium_count}</span> /{' '}
                    <span className="text-slate-500">{s.low_count}</span>
                  </td>
                  <td className="px-4 py-3 text-center"><ScorePill score={s.security_score} /></td>
                  <td className="px-4 py-3 text-slate-500 whitespace-nowrap">{formatDate(s.completed_at)}</td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      {s.xlsx_path && (
                        <a
                          href={buildDownloadUrl(`/api/reports/download/scan/${s.id}/xlsx`)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100 font-bold text-[11px]"
                        >
                          <FileSpreadsheet className="w-3.5 h-3.5" />
                          XLSX
                        </a>
                      )}
                      {s.html_path && (
                        <>
                          <button
                            onClick={() =>
                              onOpenPreview(
                                `${s.client_name} — ${s.account_name} (${s.account_id})`,
                                buildDownloadUrl(`/api/reports/download/scan/${s.id}/html`, true),
                                buildDownloadUrl(`/api/reports/download/scan/${s.id}/html`)
                              )
                            }
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100 font-bold text-[11px]"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            View
                          </button>
                          <a
                            href={buildDownloadUrl(`/api/reports/download/scan/${s.id}/html`)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 font-bold text-[11px]"
                          >
                            <FileCode2 className="w-3.5 h-3.5" />
                            HTML
                          </a>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
