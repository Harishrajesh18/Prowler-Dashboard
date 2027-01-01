import React, { useState, useEffect } from 'react';
import { Mail, Send, Users, Plus, Trash2, CheckCircle2, Pencil, KeyRound, MailCheck } from 'lucide-react';
import { apiFetch, formatDate, ROLE_LABELS } from '../../lib/api.js';
import { StatusBadge, Modal } from '../ui.jsx';

export function NotificationsTab({ onNotify }) {
  const [settings, setSettings] = useState(null);
  const [logs, setLogs] = useState([]);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);

  const load = async () => {
    try {
      const [sRes, lRes] = await Promise.all([
        apiFetch('/api/admin/notifications'),
        apiFetch('/api/admin/email-logs'),
      ]);
      setSettings({ ...sRes.settings, smtp_pass: '' });
      setLogs(lRes.logs || []);
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const save = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      await apiFetch('/api/admin/notifications', { method: 'PUT', body: settings });
      onNotify('Admin acknowledgement email settings saved.');
      await load();
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setSaving(false);
    }
  };

  const sendTest = async () => {
    setTesting(true);
    try {
      const res = await apiFetch('/api/admin/notifications/test', {
        method: 'POST',
        body: { recipients: settings.admin_emails },
      });
      onNotify(`Test email result: ${res.status} — ${res.details || res.error || ''}`, res.status === 'FAILED' ? 'error' : 'success');
      await load();
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setTesting(false);
    }
  };

  if (!settings) return <div className="p-6 text-xs text-slate-400">Loading email settings...</div>;

  return (
    <div className="space-y-6">
      <form onSubmit={save} className="bg-white rounded-xl border border-slate-200 p-5 shadow-xs space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Mail className="w-4 h-4 text-indigo-600" />
              Admin Acknowledgement Email Settings
            </h3>
            <p className="text-xs text-slate-500">
              Manage Admin Mail ID(s) notified automatically once all client scan reports are generated and completed.
            </p>
          </div>
          <button
            type="button"
            disabled={testing}
            onClick={sendTest}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-700 hover:bg-indigo-100 font-bold"
          >
            <Send className="w-3.5 h-3.5" /> {testing ? 'Sending...' : 'Send Test Email'}
          </button>
        </div>

        <div>
          <label className="block font-bold text-slate-700 mb-1">Admin Mail ID(s) (comma-separated)</label>
          <input
            required
            value={settings.admin_emails}
            onChange={(e) => setSettings({ ...settings, admin_emails: e.target.value })}
            className="w-full px-3 py-2 rounded-lg border border-slate-300"
            placeholder="admin@company.com, secops-lead@company.com"
          />
        </div>

        <div className="flex flex-wrap gap-6">
          <label className="flex items-center gap-2 font-semibold text-slate-700">
            <input type="checkbox" checked={settings.auto_ack_on_batch_complete} onChange={(e) => setSettings({ ...settings, auto_ack_on_batch_complete: e.target.checked })} />
            Auto-send acknowledgement after manual batch scans complete
          </label>
          <label className="flex items-center gap-2 font-semibold text-slate-700">
            <input type="checkbox" checked={settings.auto_ack_on_schedule_complete} onChange={(e) => setSettings({ ...settings, auto_ack_on_schedule_complete: e.target.checked })} />
            Auto-send acknowledgement after scheduled scans complete
          </label>
        </div>

        <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-3">
          <label className="flex items-center gap-2 font-bold text-slate-800">
            <input type="checkbox" checked={settings.smtp_enabled} onChange={(e) => setSettings({ ...settings, smtp_enabled: e.target.checked })} />
            Enable Live SMTP Delivery (when off, emails are safely logged below for preview)
          </label>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block font-bold text-slate-600 mb-1">SMTP Host</label>
              <input value={settings.smtp_host} onChange={(e) => setSettings({ ...settings, smtp_host: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white" placeholder="smtp.office365.com" />
            </div>
            <div>
              <label className="block font-bold text-slate-600 mb-1">SMTP Port</label>
              <input type="number" value={settings.smtp_port} onChange={(e) => setSettings({ ...settings, smtp_port: Number(e.target.value) })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white" />
            </div>
            <div>
              <label className="block font-bold text-slate-600 mb-1">From Address</label>
              <input value={settings.from_address} onChange={(e) => setSettings({ ...settings, from_address: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white" />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block font-bold text-slate-600 mb-1">SMTP Username</label>
              <input value={settings.smtp_user} onChange={(e) => setSettings({ ...settings, smtp_user: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white" />
            </div>
            <div>
              <label className="block font-bold text-slate-600 mb-1">SMTP Password {settings.has_smtp_password ? '(stored encrypted)' : ''}</label>
              <input type="password" value={settings.smtp_pass} onChange={(e) => setSettings({ ...settings, smtp_pass: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white" placeholder={settings.has_smtp_password ? '(leave blank to keep)' : '••••••••'} />
            </div>
          </div>

          <label className="flex items-center gap-2 text-slate-700 font-medium">
            <input type="checkbox" checked={settings.smtp_secure} onChange={(e) => setSettings({ ...settings, smtp_secure: e.target.checked })} />
            Use SSL/TLS (port 465)
          </label>
        </div>

        <div className="flex justify-end">
          <button type="submit" disabled={saving} className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold">
            <CheckCircle2 className="w-4 h-4" /> {saving ? 'Saving...' : 'Save Settings'}
          </button>
        </div>
      </form>

      {/* Delivery Logs */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50/60">
          <h3 className="text-sm font-bold text-slate-900">Acknowledgement Email Delivery Log</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/70 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-2.5">Subject</th>
                <th className="px-4 py-2.5">Recipients</th>
                <th className="px-4 py-2.5">Mode</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Details</th>
                <th className="px-4 py-2.5">Sent At</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {logs.length === 0 ? (
                <tr><td colSpan="6" className="px-4 py-6 text-center text-slate-400">No emails logged yet.</td></tr>
              ) : (
                logs.map((l) => (
                  <tr key={l.id} className="hover:bg-slate-50">
                    <td className="px-4 py-2.5 font-semibold text-slate-900 max-w-xs truncate">{l.subject}</td>
                    <td className="px-4 py-2.5 text-slate-600">{l.recipients}</td>
                    <td className="px-4 py-2.5 font-mono text-[10px]">{l.delivery_mode}</td>
                    <td className="px-4 py-2.5"><StatusBadge status={l.status} /></td>
                    <td className="px-4 py-2.5 text-[11px] text-slate-500 max-w-xs truncate">{l.details}</td>
                    <td className="px-4 py-2.5 text-[11px] text-slate-500 whitespace-nowrap">{formatDate(l.sent_at)}</td>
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

export function UsersRolesTab({ clients, currentUser, onNotify }) {
  const [users, setUsers] = useState([]);
  const [modalOpen, setModalOpen] = useState(false);
  const [timeoutDrafts, setTimeoutDrafts] = useState({});
  const [sendingResetId, setSendingResetId] = useState(null);
  const [editModal, setEditModal] = useState({ open: false, user: null, name: '', email: '', role: 'VIEWER', is_active: true, session_timeout_minutes: 60, assigned_client_ids: [] });
  const [editSaving, setEditSaving] = useState(false);
  const [pwdModal, setPwdModal] = useState({ open: false, user: null, password: '', confirm_password: '' });
  const [pwdSaving, setPwdSaving] = useState(false);
  const [pwdError, setPwdError] = useState('');
  const [form, setForm] = useState({
    name: '',
    email: '',
    password: '',
    role: 'VIEWER',
    session_timeout_minutes: 60,
    assigned_client_ids: [],
  });

  const load = async () => {
    try {
      const res = await apiFetch('/api/admin/users');
      const list = res.users || [];
      setUsers(list);
      const drafts = {};
      for (const u of list) drafts[u.id] = u.session_timeout_minutes || 60;
      setTimeoutDrafts(drafts);
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const createUser = async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/admin/users', { method: 'POST', body: form });
      onNotify(`User ${form.email} created with role ${form.role} (session: ${form.session_timeout_minutes}m).`);
      setModalOpen(false);
      setForm({ name: '', email: '', password: '', role: 'VIEWER', session_timeout_minutes: 60, assigned_client_ids: [] });
      load();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const changeSessionTimeout = async (u) => {
    const mins = Math.round(Number(timeoutDrafts[u.id]));
    if (!Number.isFinite(mins) || mins < 1 || mins > 10080) {
      return onNotify('Session expiry must be between 1 and 10080 minutes (7 days).', 'error');
    }
    try {
      await apiFetch(`/api/admin/users/${u.id}`, { method: 'PUT', body: { session_timeout_minutes: mins } });
      onNotify(`${u.email} session expiry updated to ${mins} minute(s) (applies on next login).`);
      load();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const changeRole = async (u, nextRole) => {
    try {
      await apiFetch(`/api/admin/users/${u.id}`, { method: 'PUT', body: { role: nextRole } });
      onNotify(`${u.email} role updated to ${nextRole}.`);
      load();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const toggleActive = async (u) => {
    try {
      await apiFetch(`/api/admin/users/${u.id}`, { method: 'PUT', body: { is_active: !u.is_active } });
      onNotify(`${u.email} ${u.is_active ? 'deactivated' : 'activated'}.`);
      load();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const deleteUser = async (u) => {
    if (!confirm(`Delete user "${u.email}"?`)) return;
    try {
      await apiFetch(`/api/admin/users/${u.id}`, { method: 'DELETE' });
      onNotify('User deleted.');
      load();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const openEditUser = (u) => {
    setEditModal({
      open: true,
      user: u,
      name: u.name || '',
      email: u.email || '',
      role: u.role || 'VIEWER',
      is_active: Boolean(u.is_active),
      session_timeout_minutes: u.session_timeout_minutes || 60,
      assigned_client_ids: Array.isArray(u.assigned_client_ids) ? [...u.assigned_client_ids] : [],
    });
  };

  const submitEditUser = async (e) => {
    e.preventDefault();
    if (!editModal.user) return;
    if (!editModal.name.trim()) return onNotify('Full Name is required.', 'error');
    if (!editModal.email.trim() || !editModal.email.includes('@')) return onNotify('Enter a valid Email Address.', 'error');
    const mins = Math.round(Number(editModal.session_timeout_minutes));
    if (!Number.isFinite(mins) || mins < 1 || mins > 10080) {
      return onNotify('Session expiry must be between 1 and 10080 minutes (7 days).', 'error');
    }
    setEditSaving(true);
    try {
      await apiFetch(`/api/admin/users/${editModal.user.id}`, {
        method: 'PUT',
        body: {
          name: editModal.name.trim(),
          email: editModal.email.trim(),
          role: editModal.role,
          is_active: editModal.is_active,
          session_timeout_minutes: mins,
          assigned_client_ids: editModal.assigned_client_ids,
        },
      });
      onNotify(`Updated user ${editModal.email.trim()}.`);
      setEditModal({ open: false, user: null, name: '', email: '', role: 'VIEWER', is_active: true, session_timeout_minutes: 60, assigned_client_ids: [] });
      await load();
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setEditSaving(false);
    }
  };

  const toggleEditClientScope = (cid) => {
    setEditModal((m) => {
      const has = m.assigned_client_ids.includes(cid);
      return { ...m, assigned_client_ids: has ? m.assigned_client_ids.filter((x) => x !== cid) : [...m.assigned_client_ids, cid] };
    });
  };

  const openChangePassword = (u) => {
    setPwdError('');
    setPwdModal({ open: true, user: u, password: '', confirm_password: '' });
  };

  const submitChangePassword = async (e) => {
    e.preventDefault();
    setPwdError('');
    if (!pwdModal.user) return;
    if (pwdModal.password.length < 8) {
      setPwdError('Password must be at least 8 characters.');
      return;
    }
    if (pwdModal.password !== pwdModal.confirm_password) {
      setPwdError('Password and confirmation do not match.');
      return;
    }
    setPwdSaving(true);
    try {
      const res = await apiFetch(`/api/admin/users/${pwdModal.user.id}/change-password`, {
        method: 'POST',
        body: { password: pwdModal.password, confirm_password: pwdModal.confirm_password },
      });
      onNotify(res.message || `Password updated for ${pwdModal.user.email}.`);
      setPwdModal({ open: false, user: null, password: '', confirm_password: '' });
      if (res.is_self) {
        setTimeout(() => {
          localStorage.removeItem('prowler_hub_token');
          window.dispatchEvent(new Event('prowler-auth-expired'));
        }, 1200);
      }
    } catch (err) {
      setPwdError(err.message);
    } finally {
      setPwdSaving(false);
    }
  };

  const sendResetEmail = async (u) => {
    if (!confirm(`Send a single-use password reset link to ${u.email}?`)) return;
    setSendingResetId(u.id);
    try {
      const res = await apiFetch(`/api/admin/users/${u.id}/send-reset`, { method: 'POST' });
      onNotify(res.message || `Password reset email sent to ${u.email}.`);
    } catch (err) {
      onNotify(err.message, 'error');
    } finally {
      setSendingResetId(null);
    }
  };

  const toggleClientScope = (cid) => {
    setForm((f) => {
      const has = f.assigned_client_ids.includes(cid);
      return { ...f, assigned_client_ids: has ? f.assigned_client_ids.filter((x) => x !== cid) : [...f.assigned_client_ids, cid] };
    });
  };

  return (
    <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between bg-slate-50/60">
        <div>
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <Users className="w-4 h-4 text-indigo-600" />
            User Creation &amp; Role Assignment
          </h3>
          <p className="text-xs text-slate-500">
            Admin: full portal control · Security Analyst: scan &amp; region control + downloads · Viewer: report viewing &amp; downloads (optionally scoped per client).
          </p>
        </div>
        <button onClick={() => setModalOpen(true)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold">
          <Plus className="w-3.5 h-3.5" /> Create User
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="bg-slate-100/70 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
              <th className="px-4 py-2.5">Name</th>
              <th className="px-4 py-2.5">Email</th>
              <th className="px-4 py-2.5">Role Assignment</th>
              <th className="px-4 py-2.5">Session Expiry (min)</th>
              <th className="px-4 py-2.5">Client Scope</th>
              <th className="px-4 py-2.5">Status</th>
              <th className="px-4 py-2.5">Last Login</th>
              <th className="px-4 py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {users.map((u) => (
              <tr key={u.id} className="hover:bg-slate-50">
                <td className="px-4 py-3 font-bold text-slate-900">{u.name}</td>
                <td className="px-4 py-3 text-slate-600">{u.email}</td>
                <td className="px-4 py-3">
                  <select
                    value={u.role}
                    disabled={u.id === currentUser.id}
                    onChange={(e) => changeRole(u, e.target.value)}
                    className="px-2 py-1 text-xs font-bold rounded-lg border border-slate-300 bg-white disabled:opacity-60"
                  >
                    <option value="ADMIN">{ROLE_LABELS.ADMIN}</option>
                    <option value="ANALYST">{ROLE_LABELS.ANALYST}</option>
                    <option value="VIEWER">{ROLE_LABELS.VIEWER}</option>
                  </select>
                </td>
                <td className="px-4 py-3">
                  <div className="inline-flex items-center gap-1.5">
                    <input
                      type="number"
                      min={1}
                      max={10080}
                      value={timeoutDrafts[u.id] ?? u.session_timeout_minutes ?? 60}
                      onChange={(e) => setTimeoutDrafts((d) => ({ ...d, [u.id]: e.target.value }))}
                      className="w-20 px-2 py-1 text-xs font-mono font-bold rounded-lg border border-slate-300 bg-white"
                      title="Session expiry per login in minutes (1–10080; default 60 = 1 hour)"
                    />
                    <button
                      type="button"
                      onClick={() => changeSessionTimeout(u)}
                      className="px-2 py-1 rounded-lg bg-slate-900 dark:bg-indigo-600 hover:bg-slate-800 text-white text-[10px] font-bold"
                    >
                      Save
                    </button>
                  </div>
                </td>
                <td className="px-4 py-3 text-[11px] text-slate-600">
                  {u.role !== 'VIEWER' || u.assigned_client_ids.length === 0
                    ? 'All Clients'
                    : u.assigned_client_ids.map((cid) => clients.find((c) => c.id === cid)?.name || cid).join(', ')}
                </td>
                <td className="px-4 py-3">
                  <button
                    disabled={u.id === currentUser.id}
                    onClick={() => toggleActive(u)}
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${u.is_active ? 'bg-emerald-50 text-emerald-700 border-emerald-200' : 'bg-slate-100 text-slate-500 border-slate-200'}`}
                  >
                    {u.is_active ? 'Active' : 'Disabled'}
                  </button>
                </td>
                <td className="px-4 py-3 text-[11px] text-slate-500 whitespace-nowrap">{formatDate(u.last_login_at)}</td>
                <td className="px-4 py-3 text-right whitespace-nowrap">
                  <div className="inline-flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => openEditUser(u)}
                      title="Edit User"
                      className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-[11px] font-semibold text-slate-700"
                    >
                      <Pencil className="w-3 h-3" /> Edit
                    </button>
                    <button
                      type="button"
                      onClick={() => openChangePassword(u)}
                      title="Change Password Directly"
                      className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-indigo-200 bg-indigo-50 hover:bg-indigo-100 text-[11px] font-semibold text-indigo-700"
                    >
                      <KeyRound className="w-3 h-3" /> Password
                    </button>
                    <button
                      type="button"
                      disabled={sendingResetId === u.id || !u.is_active}
                      onClick={() => sendResetEmail(u)}
                      title="Send Password Reset Link by Email"
                      className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-amber-200 bg-amber-50 hover:bg-amber-100 text-[11px] font-semibold text-amber-800 disabled:opacity-50"
                    >
                      <MailCheck className="w-3 h-3" /> {sendingResetId === u.id ? 'Sending...' : 'Reset'}
                    </button>
                    {u.id !== currentUser.id && (
                      <button
                        type="button"
                        onClick={() => deleteUser(u)}
                        title="Delete User"
                        className="p-1.5 rounded-lg border border-red-200 hover:bg-red-50 text-red-600"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Modal open={modalOpen} title="Create User & Assign Role" onClose={() => setModalOpen(false)} maxWidth="max-w-lg">
        <form onSubmit={createUser} className="space-y-3.5 text-xs">
          <div>
            <label className="block font-bold text-slate-700 mb-1">Full Name <span className="text-red-500">*</span></label>
            <input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" />
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Email <span className="text-red-500">*</span></label>
            <input required type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-bold text-slate-700 mb-1">Password (min 8 chars) <span className="text-red-500">*</span></label>
              <input required minLength={8} type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" />
            </div>
            <div>
              <label className="block font-bold text-slate-700 mb-1">Role <span className="text-red-500">*</span></label>
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white">
                <option value="ADMIN">Admin</option>
                <option value="ANALYST">Security Analyst</option>
                <option value="VIEWER">Viewer (Report Download)</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block font-bold text-slate-700 mb-1">Session Expiry per Login (minutes)</label>
            <input
              type="number"
              min={1}
              max={10080}
              required
              value={form.session_timeout_minutes}
              onChange={(e) => setForm({ ...form, session_timeout_minutes: Number(e.target.value) })}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono"
            />
            <div className="text-[10px] text-slate-400 mt-0.5">Default: 60 minutes (1 hour). Allowed range: 1–10,080 minutes (7 days).</div>
          </div>

          {form.role === 'VIEWER' && (
            <div>
              <label className="block font-bold text-slate-700 mb-1">Restrict to Specific Clients (leave empty for all)</label>
              <div className="flex flex-wrap gap-2">
                {clients.map((c) => {
                  const active = form.assigned_client_ids.includes(c.id);
                  return (
                    <button
                      type="button"
                      key={c.id}
                      onClick={() => toggleClientScope(c.id)}
                      className={`px-2.5 py-1 rounded-lg border text-[11px] font-bold transition ${active ? 'bg-indigo-600 text-white border-indigo-600' : 'bg-white text-slate-600 border-slate-300'}`}
                    >
                      {c.name}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setModalOpen(false)} className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 text-white font-bold hover:bg-indigo-700">Create User</button>
          </div>
        </form>
      </Modal>

      {/* Edit User Modal */}
      <Modal
        open={editModal.open}
        title="Edit User"
        subtitle={editModal.user ? `Update details, role, status, and session limit for ${editModal.user.email}` : ''}
        onClose={() => setEditModal({ open: false, user: null, name: '', email: '', role: 'VIEWER', is_active: true, session_timeout_minutes: 60, assigned_client_ids: [] })}
        maxWidth="max-w-lg"
      >
        <form onSubmit={submitEditUser} className="space-y-3.5 text-xs">
          <div>
            <label className="block font-bold text-slate-700 mb-1">Full Name <span className="text-red-500">*</span></label>
            <input required value={editModal.name} onChange={(e) => setEditModal((m) => ({ ...m, name: e.target.value }))} className="w-full px-3 py-2 rounded-lg border border-slate-300" />
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Email <span className="text-red-500">*</span></label>
            <input required type="email" value={editModal.email} onChange={(e) => setEditModal((m) => ({ ...m, email: e.target.value }))} className="w-full px-3 py-2 rounded-lg border border-slate-300" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-bold text-slate-700 mb-1">Role <span className="text-red-500">*</span></label>
              <select
                value={editModal.role}
                disabled={editModal.user?.id === currentUser.id}
                onChange={(e) => setEditModal((m) => ({ ...m, role: e.target.value }))}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white disabled:opacity-60"
              >
                <option value="ADMIN">Admin</option>
                <option value="ANALYST">Security Analyst</option>
                <option value="VIEWER">Viewer (Report Download)</option>
              </select>
            </div>
            <div>
              <label className="block font-bold text-slate-700 mb-1">Account Status</label>
              <select
                value={editModal.is_active ? 'ACTIVE' : 'DISABLED'}
                disabled={editModal.user?.id === currentUser.id}
                onChange={(e) => setEditModal((m) => ({ ...m, is_active: e.target.value === 'ACTIVE' }))}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white disabled:opacity-60"
              >
                <option value="ACTIVE">Active</option>
                <option value="DISABLED">Disabled</option>
              </select>
            </div>
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Session Expiry per Login (minutes)</label>
            <input
              type="number"
              min={1}
              max={10080}
              required
              value={editModal.session_timeout_minutes}
              onChange={(e) => setEditModal((m) => ({ ...m, session_timeout_minutes: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono"
            />
            <div className="text-[10px] text-slate-400 mt-0.5">Range: 1–10,080 minutes (default: 60 = 1 hour).</div>
          </div>
          {editModal.role === 'VIEWER' && (
            <div>
              <label className="block font-bold text-slate-700 mb-1">Restrict to Specific Clients (leave empty for all)</label>
              <div className="flex flex-wrap gap-2">
                {clients.map((c) => {
                  const active = editModal.assigned_client_ids.includes(c.id);
                  return (
                    <button
                      type="button"
                      key={c.id}
                      onClick={() => toggleEditClientScope(c.id)}
                      className={`px-2.5 py-1 rounded-lg border text-[11px] font-bold transition ${active ? 'bg-indigo-600 text-white border-indigo-600' : 'bg-white text-slate-600 border-slate-300'}`}
                    >
                      {c.name}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setEditModal({ open: false, user: null, name: '', email: '', role: 'VIEWER', is_active: true, session_timeout_minutes: 60, assigned_client_ids: [] })}
              className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold"
            >
              Cancel
            </button>
            <button type="submit" disabled={editSaving} className="px-4 py-2 rounded-lg bg-indigo-600 text-white font-bold hover:bg-indigo-700 disabled:opacity-60">
              {editSaving ? 'Saving...' : 'Save Changes'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Direct Admin Change Password Modal */}
      <Modal
        open={pwdModal.open}
        title="Change User Password"
        subtitle={pwdModal.user ? `Set a new password directly for ${pwdModal.user.email} (existing sessions will be revoked).` : ''}
        onClose={() => { setPwdError(''); setPwdModal({ open: false, user: null, password: '', confirm_password: '' }); }}
        maxWidth="max-w-md"
      >
        <form onSubmit={submitChangePassword} className="space-y-3.5 text-xs">
          {pwdError && (
            <div className="px-3 py-2 rounded-lg bg-red-50 border border-red-200 text-red-700 font-semibold">
              {pwdError}
            </div>
          )}
          <div>
            <label className="block font-bold text-slate-700 mb-1">New Password (min 8 chars) <span className="text-red-500">*</span></label>
            <input
              type="password"
              required
              minLength={8}
              value={pwdModal.password}
              onChange={(e) => setPwdModal((m) => ({ ...m, password: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg border border-slate-300"
              placeholder="Enter new password"
            />
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Confirm New Password <span className="text-red-500">*</span></label>
            <input
              type="password"
              required
              minLength={8}
              value={pwdModal.confirm_password}
              onChange={(e) => setPwdModal((m) => ({ ...m, confirm_password: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg border border-slate-300"
              placeholder="Re-enter new password"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => { setPwdError(''); setPwdModal({ open: false, user: null, password: '', confirm_password: '' }); }}
              className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold"
            >
              Cancel
            </button>
            <button type="submit" disabled={pwdSaving} className="px-4 py-2 rounded-lg bg-indigo-600 text-white font-bold hover:bg-indigo-700 disabled:opacity-60">
              {pwdSaving ? 'Saving...' : 'Save Password'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
