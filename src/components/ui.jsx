import React, { useState, useMemo, useRef, useEffect } from 'react';
import { X, Check, ChevronDown, Globe2, ShieldAlert, KeyRound, Users, ShieldCheck } from 'lucide-react';
import { AUTH_METHOD_LABELS } from '../lib/api.js';

export function AuthBadge({ method }) {
  const styles = {
    IAM_USER: 'bg-blue-50 text-blue-700 border-blue-200',
    CENTRALIZED_IAM_USER: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    IAM_ROLE: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  };
  const icons = {
    IAM_USER: <KeyRound className="w-3 h-3" />,
    CENTRALIZED_IAM_USER: <Users className="w-3 h-3" />,
    IAM_ROLE: <ShieldCheck className="w-3 h-3" />,
  };
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold border whitespace-nowrap ${styles[method] || 'bg-slate-100 text-slate-700 border-slate-200'}`}>
      {icons[method]}
      {AUTH_METHOD_LABELS[method] || method}
    </span>
  );
}

export function AccountModeBadge({ mode }) {
  const isSingle = mode === 'SINGLE';
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wide border ${isSingle ? 'bg-amber-50 text-amber-700 border-amber-200' : 'bg-slate-100 text-slate-700 border-slate-300'}`}>
      {isSingle ? 'Single Account' : 'Multi-Account'}
    </span>
  );
}

export function ScorePill({ score }) {
  const cls =
    score >= 85
      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
      : score >= 60
      ? 'bg-orange-50 text-orange-700 border-orange-200'
      : 'bg-red-50 text-red-700 border-red-200';
  return <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-xs font-bold border ${cls}`}>{score}%</span>;
}

export function StatusBadge({ status }) {
  const map = {
    COMPLETED: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    RUNNING: 'bg-blue-50 text-blue-700 border-blue-200',
    PROCESSING: 'bg-blue-50 text-blue-700 border-blue-200',
    QUEUED: 'bg-amber-50 text-amber-700 border-amber-200',
    PENDING: 'bg-amber-50 text-amber-700 border-amber-200',
    SCHEDULED: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    FAILED: 'bg-red-50 text-red-700 border-red-200',
    PARTIAL: 'bg-amber-50 text-amber-700 border-amber-200',
    SENT: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    SIMULATED: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    SKIPPED: 'bg-slate-100 text-slate-600 border-slate-200',
    NEVER: 'bg-slate-100 text-slate-500 border-slate-200',
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${map[status] || map.NEVER}`}>
      {status || 'NEVER'}
    </span>
  );
}

export function formatDuration(seconds) {
  if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) return '—';
  const s = Math.max(0, Math.round(Number(seconds)));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return `${m}m ${rem}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export function Modal({ open, title, subtitle, onClose, maxWidth = 'max-w-2xl', children }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-[1px] p-4">
      <div className={`bg-white rounded-xl shadow-2xl border border-slate-200 w-full ${maxWidth} max-h-[92vh] flex flex-col overflow-hidden`}>
        <div className="flex items-start justify-between px-5 py-4 border-b border-slate-200 bg-slate-50/70">
          <div>
            <h3 className="text-base font-bold text-slate-900">{title}</h3>
            {subtitle && <p className="text-xs text-slate-500 mt-0.5">{subtitle}</p>}
          </div>
          <button onClick={onClose} className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-200/70 transition">
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto scrollbar-thin">{children}</div>
      </div>
    </div>
  );
}

export function RegionMultiPicker({ regions, selected = [], onChange, onSave, compact = false, disabled = false }) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const [draft, setDraft] = useState(selected);
  const ref = useRef(null);

  useEffect(() => {
    setDraft(selected);
  }, [selected, open]);

  useEffect(() => {
    function handleOutside(e) {
      if (ref.current && !ref.current.contains(e.target)) setOpen(false);
    }
    if (open) document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, [open]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return regions;
    return regions.filter((r) => r.code.toLowerCase().includes(q) || r.name.toLowerCase().includes(q) || r.group.toLowerCase().includes(q));
  }, [regions, search]);

  const toggleRegion = (code) => {
    const next = draft.includes(code) ? draft.filter((c) => c !== code) : [...draft, code];
    setDraft(next);
    if (!onSave && onChange) onChange(next);
  };

  const applyPreset = (codes) => {
    setDraft(codes);
    if (!onSave && onChange) onChange(codes);
  };

  const handleApplySave = async () => {
    if (draft.length === 0) return;
    if (onSave) {
      await onSave(draft);
    } else if (onChange) {
      onChange(draft);
    }
    setOpen(false);
  };

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        disabled={disabled}
        onClick={() => setOpen((o) => !o)}
        className={`inline-flex items-center justify-between gap-2 rounded-lg border border-slate-300 bg-white hover:border-indigo-400 transition text-left ${
          compact ? 'px-2.5 py-1.5 text-xs min-w-[175px]' : 'w-full px-3 py-2 text-sm'
        } ${disabled ? 'opacity-60 cursor-not-allowed' : ''}`}
      >
        <span className="flex items-center gap-1.5 flex-wrap">
          <Globe2 className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
          {selected.length === 0 ? (
            <span className="text-slate-400">Select regions...</span>
          ) : selected.length <= 2 ? (
            selected.map((c) => (
              <span key={c} className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-[10px] font-semibold">
                {c}
              </span>
            ))
          ) : (
            <>
              <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-[10px] font-semibold">
                {selected[0]}
              </span>
              <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-bold">
                +{selected.length - 1} more ({selected.length})
              </span>
            </>
          )}
        </span>
        <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
      </button>

      {open && (
        <div className="absolute right-0 mt-1.5 w-80 bg-white rounded-xl border border-slate-200 shadow-xl z-40 p-3">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search region code or name..."
            className="w-full px-2.5 py-1.5 text-xs rounded-lg border border-slate-200 focus:outline-none focus:border-indigo-500 mb-2"
          />
          <div className="flex items-center gap-1.5 mb-2 flex-wrap">
            <button type="button" onClick={() => applyPreset(['ap-south-1', 'ap-southeast-1', 'eu-central-1', 'us-east-1'])} className="text-[10px] px-2 py-0.5 rounded bg-slate-100 hover:bg-slate-200 font-semibold text-slate-700">
              Common (4)
            </button>
            <button type="button" onClick={() => applyPreset(regions.filter((r) => r.group === 'Asia Pacific').map((r) => r.code))} className="text-[10px] px-2 py-0.5 rounded bg-slate-100 hover:bg-slate-200 font-semibold text-slate-700">
              APAC
            </button>
            <button type="button" onClick={() => applyPreset(regions.map((r) => r.code))} className="text-[10px] px-2 py-0.5 rounded bg-slate-100 hover:bg-slate-200 font-semibold text-slate-700">
              All ({regions.length})
            </button>
            <button type="button" onClick={() => applyPreset([])} className="text-[10px] px-2 py-0.5 rounded bg-red-50 hover:bg-red-100 font-semibold text-red-600 ml-auto">
              Clear
            </button>
          </div>
          <div className="max-h-52 overflow-y-auto scrollbar-thin divide-y divide-slate-100 border border-slate-100 rounded-lg">
            {filtered.map((r) => {
              const checked = draft.includes(r.code);
              return (
                <button
                  key={r.code}
                  type="button"
                  onClick={() => toggleRegion(r.code)}
                  className={`w-full flex items-center justify-between px-2.5 py-2 text-left text-xs transition ${checked ? 'bg-indigo-50/70' : 'hover:bg-slate-50'}`}
                >
                  <div>
                    <div className="font-mono font-semibold text-slate-800">{r.code}</div>
                    <div className="text-[10px] text-slate-500">{r.name}</div>
                  </div>
                  <div className={`w-4 h-4 rounded border flex items-center justify-center ${checked ? 'bg-indigo-600 border-indigo-600 text-white' : 'border-slate-300 bg-white'}`}>
                    {checked && <Check className="w-3 h-3" />}
                  </div>
                </button>
              );
            })}
          </div>
          <div className="flex items-center justify-between pt-2.5 mt-2 border-t border-slate-100">
            <span className="text-[11px] font-semibold text-slate-600">{draft.length} selected</span>
            <div className="flex gap-1.5">
              <button type="button" onClick={() => setOpen(false)} className="px-2.5 py-1 text-xs rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 font-medium">
                Close
              </button>
              {onSave && (
                <button
                  type="button"
                  disabled={draft.length === 0}
                  onClick={handleApplySave}
                  className="px-3 py-1 text-xs rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-40 font-semibold"
                >
                  Save Regions
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function Toast({ toast, onDismiss }) {
  if (!toast) return null;
  const isErr = toast.type === 'error';
  return (
    <div className="fixed bottom-5 right-5 z-[60] max-w-sm">
      <div className={`flex items-start gap-2.5 px-4 py-3 rounded-xl shadow-2xl border text-sm font-medium ${isErr ? 'toast-error' : 'toast-success'}`}>
        {isErr && <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />}
        <span className="flex-1 text-xs leading-relaxed">{toast.message}</span>
        <button onClick={onDismiss} className="opacity-75 hover:opacity-100">
          <X className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
