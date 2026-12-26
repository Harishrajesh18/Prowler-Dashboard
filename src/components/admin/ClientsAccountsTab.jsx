import React, { useState } from 'react';
import { Plus, Trash2, Edit2, Building2, KeyRound, ShieldCheck, Server } from 'lucide-react';
import { apiFetch } from '../../lib/api.js';
import { AuthBadge, AccountModeBadge, Modal, RegionMultiPicker } from '../ui.jsx';

export default function ClientsAccountsTab({ clients, accounts, profiles, regions, onRefresh, onNotify }) {
  const [clientModal, setClientModal] = useState({ open: false, data: null });
  const [clientForm, setClientForm] = useState({ name: '', description: '', account_mode: 'MULTI', contact_email: '' });

  const [profileModal, setProfileModal] = useState(false);
  const [profileForm, setProfileForm] = useState({
    name: '',
    description: '',
    hub_account_id: '',
    iam_username: '',
    access_key_id: '',
    secret_access_key: '',
    default_role_name: 'ProwlerReadOnlyAuditRole',
    default_external_id: '',
  });

  const [accountModal, setAccountModal] = useState({ open: false, editing: null });
  const [accountForm, setAccountForm] = useState({
    client_id: '',
    account_id: '',
    account_name: '',
    auth_method: 'IAM_USER',
    iam_username: '',
    access_key_id: '',
    secret_access_key: '',
    centralized_profile_id: '',
    role_arn: '',
    external_id: '',
    role_session_name: 'ProwlerAuditSession',
    regions: ['ap-south-1'],
    environment: 'Production',
  });

  // --- Client CRUD ---
  const openNewClient = () => {
    setClientForm({ name: '', description: '', account_mode: 'MULTI', contact_email: '' });
    setClientModal({ open: true, data: null });
  };

  const openEditClient = (c) => {
    setClientForm({ name: c.name, description: c.description || '', account_mode: c.account_mode, contact_email: c.contact_email || '' });
    setClientModal({ open: true, data: c });
  };

  const saveClient = async (e) => {
    e.preventDefault();
    try {
      if (clientModal.data) {
        await apiFetch(`/api/clients/${clientModal.data.id}`, { method: 'PUT', body: clientForm });
        onNotify('Client updated.');
      } else {
        await apiFetch('/api/clients', { method: 'POST', body: clientForm });
        onNotify('Client created.');
      }
      setClientModal({ open: false, data: null });
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const toggleClientMode = async (c) => {
    const next = c.account_mode === 'SINGLE' ? 'MULTI' : 'SINGLE';
    try {
      await apiFetch(`/api/clients/${c.id}`, { method: 'PUT', body: { account_mode: next } });
      onNotify(`${c.name} switched to ${next === 'SINGLE' ? 'Single-Account' : 'Multi-Account'} mode.`);
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const deleteClient = async (c) => {
    if (!confirm(`Delete client "${c.name}" and all its accounts & scan reports?`)) return;
    try {
      await apiFetch(`/api/clients/${c.id}`, { method: 'DELETE' });
      onNotify('Client deleted.');
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  // --- Centralized IAM Profile CRUD ---
  const saveProfile = async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/centralized-profiles', { method: 'POST', body: profileForm });
      onNotify('Centralized IAM User profile saved (credentials encrypted at rest).');
      setProfileModal(false);
      setProfileForm({
        name: '',
        description: '',
        hub_account_id: '',
        iam_username: '',
        access_key_id: '',
        secret_access_key: '',
        default_role_name: 'ProwlerReadOnlyAuditRole',
        default_external_id: '',
      });
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const deleteProfile = async (p) => {
    if (!confirm(`Delete centralized profile "${p.name}"?`)) return;
    try {
      await apiFetch(`/api/centralized-profiles/${p.id}`, { method: 'DELETE' });
      onNotify('Centralized IAM profile deleted.');
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  // --- AWS Account CRUD ---
  const openNewAccount = () => {
    setAccountForm({
      client_id: clients[0]?.id || '',
      account_id: '',
      account_name: '',
      auth_method: 'IAM_USER',
      iam_username: '',
      access_key_id: '',
      secret_access_key: '',
      centralized_profile_id: profiles[0]?.id || '',
      role_arn: '',
      external_id: '',
      role_session_name: 'ProwlerAuditSession',
      regions: ['ap-south-1'],
      environment: 'Production',
    });
    setAccountModal({ open: true, editing: null });
  };

  const openEditAccount = (a) => {
    setAccountForm({
      client_id: a.client_id,
      account_id: a.account_id,
      account_name: a.account_name,
      auth_method: a.auth_method,
      iam_username: a.iam_username || '',
      access_key_id: '',
      secret_access_key: '',
      centralized_profile_id: a.centralized_profile_id || '',
      role_arn: a.role_arn || '',
      external_id: a.external_id || '',
      role_session_name: a.role_session_name || 'ProwlerAuditSession',
      regions: a.regions || ['ap-south-1'],
      environment: a.environment || 'Production',
    });
    setAccountModal({ open: true, editing: a });
  };

  const saveAccount = async (e) => {
    e.preventDefault();
    try {
      if (accountModal.editing) {
        await apiFetch(`/api/accounts/${accountModal.editing.id}`, { method: 'PUT', body: accountForm });
        onNotify('AWS Account updated.');
      } else {
        await apiFetch('/api/accounts', { method: 'POST', body: accountForm });
        onNotify('AWS Account added with encrypted credentials.');
      }
      setAccountModal({ open: false, editing: null });
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  const deleteAccount = async (a) => {
    if (!confirm(`Delete AWS account "${a.account_name}" (${a.account_id})?`)) return;
    try {
      await apiFetch(`/api/accounts/${a.id}`, { method: 'DELETE' });
      onNotify('AWS Account deleted.');
      onRefresh();
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  return (
    <div className="space-y-6">
      {/* Clients Section */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between bg-slate-50/60">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Building2 className="w-4 h-4 text-indigo-600" />
              Clients (Single-Account / Multi-Account Toggle)
            </h3>
            <p className="text-xs text-slate-500">Toggle whether a client holds a single AWS account or multiple AWS accounts.</p>
          </div>
          <button onClick={openNewClient} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold">
            <Plus className="w-3.5 h-3.5" /> Add Client
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/70 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-2.5">Client Name</th>
                <th className="px-4 py-2.5">Mode Toggle</th>
                <th className="px-4 py-2.5">Accounts</th>
                <th className="px-4 py-2.5">Contact Email</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {clients.map((c) => (
                <tr key={c.id} className="hover:bg-slate-50">
                  <td className="px-4 py-3">
                    <div className="font-bold text-slate-900">{c.name}</div>
                    <div className="text-[11px] text-slate-500">{c.description}</div>
                  </td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => toggleClientMode(c)}
                      title="Click to toggle Single/Multi Account mode"
                      className="cursor-pointer hover:opacity-80 transition"
                    >
                      <AccountModeBadge mode={c.account_mode} />
                    </button>
                  </td>
                  <td className="px-4 py-3 font-semibold text-slate-700">{c.account_count}</td>
                  <td className="px-4 py-3 text-slate-600">{c.contact_email || '—'}</td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex gap-1">
                      <button onClick={() => openEditClient(c)} className="p-1.5 rounded-lg border border-slate-200 hover:bg-slate-100 text-slate-600"><Edit2 className="w-3.5 h-3.5" /></button>
                      <button onClick={() => deleteClient(c)} className="p-1.5 rounded-lg border border-red-200 hover:bg-red-50 text-red-600"><Trash2 className="w-3.5 h-3.5" /></button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Centralized IAM Profiles Section */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between bg-slate-50/60">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-indigo-600" />
              Centralized IAM User Profiles
            </h3>
            <p className="text-xs text-slate-500">Store shared IAM User credentials once (AES-256-GCM encrypted) to scan multiple target AWS accounts.</p>
          </div>
          <button onClick={() => setProfileModal(true)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-bold">
            <Plus className="w-3.5 h-3.5" /> Add Centralized IAM
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/70 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-2.5">Profile Name</th>
                <th className="px-4 py-2.5">Hub Account / User</th>
                <th className="px-4 py-2.5">Access Key (Masked)</th>
                <th className="px-4 py-2.5">Default Target Role</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {profiles.length === 0 ? (
                <tr><td colSpan="5" className="px-4 py-6 text-center text-slate-400">No centralized profiles configured.</td></tr>
              ) : (
                profiles.map((p) => (
                  <tr key={p.id} className="hover:bg-slate-50">
                    <td className="px-4 py-3 font-bold text-slate-900">{p.name}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-600">{p.hub_account_id || '—'} / {p.iam_username || '—'}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-indigo-700 font-semibold">{p.access_key_preview}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-600">{p.default_role_name || '—'}</td>
                    <td className="px-4 py-3 text-right">
                      <button onClick={() => deleteProfile(p)} className="p-1.5 rounded-lg border border-red-200 hover:bg-red-50 text-red-600"><Trash2 className="w-3.5 h-3.5" /></button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* AWS Accounts Section */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between bg-slate-50/60">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Server className="w-4 h-4 text-indigo-600" />
              AWS Accounts &amp; Authentication Methods
            </h3>
            <p className="text-xs text-slate-500">Enforces mandatory fields per auth method: IAM User, Centralized IAM User, or IAM Role (future-ready).</p>
          </div>
          <button onClick={openNewAccount} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold">
            <Plus className="w-3.5 h-3.5" /> Add AWS Account
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-100/70 text-[11px] uppercase font-bold text-slate-600 border-b border-slate-200">
                <th className="px-4 py-2.5">Client</th>
                <th className="px-4 py-2.5">Account ID</th>
                <th className="px-4 py-2.5">Account Name</th>
                <th className="px-4 py-2.5">Auth Method</th>
                <th className="px-4 py-2.5">Credential / Role Ref</th>
                <th className="px-4 py-2.5">Default Regions</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {accounts.map((a) => (
                <tr key={a.id} className="hover:bg-slate-50">
                  <td className="px-4 py-3 font-bold text-slate-900">{a.client_name}</td>
                  <td className="px-4 py-3 font-mono font-semibold text-slate-800">{a.account_id}</td>
                  <td className="px-4 py-3">
                    <div className="font-semibold text-slate-900">{a.account_name}</div>
                    <div className="text-[11px] text-slate-500">{a.environment}</div>
                  </td>
                  <td className="px-4 py-3"><AuthBadge method={a.auth_method} /></td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-600 max-w-[220px] truncate">
                    {a.auth_method === 'IAM_USER' && `${a.iam_username || 'IAM'} · ${a.access_key_preview || 'Stored'}`}
                    {a.auth_method === 'CENTRALIZED_IAM_USER' && (a.centralized_profile?.name || 'Central Profile')}
                    {a.auth_method === 'IAM_ROLE' && a.role_arn}
                  </td>
                  <td className="px-4 py-3 text-[11px] font-mono text-slate-600">{a.regions.join(', ')}</td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex gap-1">
                      <button onClick={() => openEditAccount(a)} className="p-1.5 rounded-lg border border-slate-200 hover:bg-slate-100 text-slate-600"><Edit2 className="w-3.5 h-3.5" /></button>
                      <button onClick={() => deleteAccount(a)} className="p-1.5 rounded-lg border border-red-200 hover:bg-red-50 text-red-600"><Trash2 className="w-3.5 h-3.5" /></button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add/Edit Client Modal */}
      <Modal open={clientModal.open} title={clientModal.data ? 'Edit Client' : 'Add New Client'} onClose={() => setClientModal({ open: false, data: null })} maxWidth="max-w-lg">
        <form onSubmit={saveClient} className="space-y-4 text-xs">
          <div>
            <label className="block font-bold text-slate-700 mb-1">Client Name <span className="text-red-500">*</span></label>
            <input required value={clientForm.name} onChange={(e) => setClientForm({ ...clientForm, name: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" placeholder="e.g., UNOMINDA" />
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Account Structure Toggle <span className="text-red-500">*</span></label>
            <div className="grid grid-cols-2 gap-2">
              {['SINGLE', 'MULTI'].map((mode) => (
                <button
                  type="button"
                  key={mode}
                  onClick={() => setClientForm({ ...clientForm, account_mode: mode })}
                  className={`px-3 py-2.5 rounded-lg border font-bold text-xs transition ${clientForm.account_mode === mode ? 'bg-indigo-600 text-white border-indigo-600' : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'}`}
                >
                  {mode === 'SINGLE' ? 'Single Account Client' : 'Multi-Account Client'}
                </button>
              ))}
            </div>
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Contact Email</label>
            <input type="email" value={clientForm.contact_email} onChange={(e) => setClientForm({ ...clientForm, contact_email: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" placeholder="secops@client.com" />
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">Description</label>
            <textarea rows={2} value={clientForm.description} onChange={(e) => setClientForm({ ...clientForm, description: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setClientModal({ open: false, data: null })} className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 text-white font-bold hover:bg-indigo-700">Save Client</button>
          </div>
        </form>
      </Modal>

      {/* Add Centralized IAM Profile Modal */}
      <Modal open={profileModal} title="Add Centralized IAM User Profile" subtitle="Credentials are encrypted with AES-256-GCM before storage" onClose={() => setProfileModal(false)} maxWidth="max-w-lg">
        <form onSubmit={saveProfile} className="space-y-3 text-xs">
          <div>
            <label className="block font-bold text-slate-700 mb-1">Profile Name <span className="text-red-500">*</span></label>
            <input required value={profileForm.name} onChange={(e) => setProfileForm({ ...profileForm, name: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" placeholder="e.g., Central Security Audit Hub" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-bold text-slate-700 mb-1">Hub Account ID</label>
              <input value={profileForm.hub_account_id} onChange={(e) => setProfileForm({ ...profileForm, hub_account_id: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono" placeholder="123456789012" />
            </div>
            <div>
              <label className="block font-bold text-slate-700 mb-1">IAM Username</label>
              <input value={profileForm.iam_username} onChange={(e) => setProfileForm({ ...profileForm, iam_username: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" placeholder="prowler-central-user" />
            </div>
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">AWS Access Key ID <span className="text-red-500">*</span></label>
            <input required value={profileForm.access_key_id} onChange={(e) => setProfileForm({ ...profileForm, access_key_id: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono" placeholder="AKIA..." />
          </div>
          <div>
            <label className="block font-bold text-slate-700 mb-1">AWS Secret Access Key <span className="text-red-500">*</span></label>
            <input required type="password" value={profileForm.secret_access_key} onChange={(e) => setProfileForm({ ...profileForm, secret_access_key: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono" placeholder="••••••••••••" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-bold text-slate-700 mb-1">Default Cross-Account Role Name</label>
              <input value={profileForm.default_role_name} onChange={(e) => setProfileForm({ ...profileForm, default_role_name: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono" />
            </div>
            <div>
              <label className="block font-bold text-slate-700 mb-1">Default External ID</label>
              <input value={profileForm.default_external_id} onChange={(e) => setProfileForm({ ...profileForm, default_external_id: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono" />
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setProfileModal(false)} className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-slate-900 text-white font-bold hover:bg-slate-800">Save Profile</button>
          </div>
        </form>
      </Modal>

      {/* Add/Edit AWS Account Modal (Dynamic Mandatory Fields by Auth Method) */}
      <Modal
        open={accountModal.open}
        title={accountModal.editing ? 'Edit AWS Account' : 'Add AWS Account'}
        subtitle="Mandatory fields adapt automatically based on the selected Authentication Method"
        onClose={() => setAccountModal({ open: false, editing: null })}
        maxWidth="max-w-xl"
      >
        <form onSubmit={saveAccount} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-bold text-slate-700 mb-1">Client <span className="text-red-500">*</span></label>
              <select required value={accountForm.client_id} onChange={(e) => setAccountForm({ ...accountForm, client_id: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white">
                <option value="">Select client...</option>
                {clients.map((c) => (
                  <option key={c.id} value={c.id}>{c.name} ({c.account_mode === 'SINGLE' ? 'Single' : 'Multi'})</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-bold text-slate-700 mb-1">Environment</label>
              <select value={accountForm.environment} onChange={(e) => setAccountForm({ ...accountForm, environment: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white">
                <option>Production</option>
                <option>Staging</option>
                <option>Development</option>
                <option>Shared Services</option>
                <option>Sandbox</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-bold text-slate-700 mb-1">AWS Account ID (12 digits) <span className="text-red-500">*</span></label>
              <input required pattern="\d{12}" maxLength={12} value={accountForm.account_id} onChange={(e) => setAccountForm({ ...accountForm, account_id: e.target.value.replace(/\D/g, '') })} className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono" placeholder="826855379187" />
            </div>
            <div>
              <label className="block font-bold text-slate-700 mb-1">Account Name <span className="text-red-500">*</span></label>
              <input required value={accountForm.account_name} onChange={(e) => setAccountForm({ ...accountForm, account_name: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300" placeholder="Application Servers" />
            </div>
          </div>

          <div>
            <label className="block font-bold text-slate-700 mb-1">Authentication Method <span className="text-red-500">*</span></label>
            <div className="grid grid-cols-3 gap-2">
              {[
                { id: 'IAM_USER', label: 'IAM User', sub: 'Dedicated Keys' },
                { id: 'CENTRALIZED_IAM_USER', label: 'Centralized IAM', sub: 'Shared Hub User' },
                { id: 'IAM_ROLE', label: 'IAM Role', sub: 'AssumeRole / Future' },
              ].map((m) => (
                <button
                  type="button"
                  key={m.id}
                  onClick={() => setAccountForm({ ...accountForm, auth_method: m.id })}
                  className={`p-2.5 rounded-lg border text-left transition ${accountForm.auth_method === m.id ? 'bg-indigo-50 border-indigo-500 text-indigo-900 ring-1 ring-indigo-500' : 'bg-white border-slate-300 text-slate-700 hover:bg-slate-50'}`}
                >
                  <div className="font-bold text-xs">{m.label}</div>
                  <div className="text-[10px] opacity-75">{m.sub}</div>
                </button>
              ))}
            </div>
          </div>

          {/* Dynamic Fields: IAM_USER */}
          {accountForm.auth_method === 'IAM_USER' && (
            <div className="p-3.5 rounded-xl bg-blue-50/70 border border-blue-200 space-y-3">
              <div className="text-[11px] font-bold text-blue-800 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5" /> Separate IAM User Credentials (encrypted with AES-256-GCM)
              </div>
              <div>
                <label className="block font-bold text-slate-700 mb-1">IAM Username</label>
                <input value={accountForm.iam_username} onChange={(e) => setAccountForm({ ...accountForm, iam_username: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white" placeholder="prowler-readonly-user" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-bold text-slate-700 mb-1">
                    Access Key ID {!accountModal.editing && <span className="text-red-500">*</span>}
                  </label>
                  <input
                    required={!accountModal.editing}
                    value={accountForm.access_key_id}
                    onChange={(e) => setAccountForm({ ...accountForm, access_key_id: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white font-mono"
                    placeholder={accountModal.editing ? '(leave blank to keep stored)' : 'AKIA...'}
                  />
                </div>
                <div>
                  <label className="block font-bold text-slate-700 mb-1">
                    Secret Access Key {!accountModal.editing && <span className="text-red-500">*</span>}
                  </label>
                  <input
                    required={!accountModal.editing}
                    type="password"
                    value={accountForm.secret_access_key}
                    onChange={(e) => setAccountForm({ ...accountForm, secret_access_key: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white font-mono"
                    placeholder={accountModal.editing ? '(leave blank to keep stored)' : '••••••••'}
                  />
                </div>
              </div>
            </div>
          )}

          {/* Dynamic Fields: CENTRALIZED_IAM_USER */}
          {accountForm.auth_method === 'CENTRALIZED_IAM_USER' && (
            <div className="p-3.5 rounded-xl bg-indigo-50/70 border border-indigo-200 space-y-3">
              <div className="text-[11px] font-bold text-indigo-800 flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5" /> Centralized IAM User Profile &amp; Target Account Role
              </div>
              <div>
                <label className="block font-bold text-slate-700 mb-1">Centralized IAM Profile <span className="text-red-500">*</span></label>
                <select required value={accountForm.centralized_profile_id} onChange={(e) => setAccountForm({ ...accountForm, centralized_profile_id: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white">
                  <option value="">Select centralized profile...</option>
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>{p.name} ({p.access_key_preview})</option>
                  ))}
                </select>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-bold text-slate-700 mb-1">Target Role ARN (optional override)</label>
                  <input value={accountForm.role_arn} onChange={(e) => setAccountForm({ ...accountForm, role_arn: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white font-mono" placeholder="arn:aws:iam::...:role/ProwlerReadOnlyAuditRole" />
                </div>
                <div>
                  <label className="block font-bold text-slate-700 mb-1">External ID</label>
                  <input value={accountForm.external_id} onChange={(e) => setAccountForm({ ...accountForm, external_id: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white font-mono" placeholder="Optional STS ExternalId" />
                </div>
              </div>
            </div>
          )}

          {/* Dynamic Fields: IAM_ROLE */}
          {accountForm.auth_method === 'IAM_ROLE' && (
            <div className="p-3.5 rounded-xl bg-emerald-50/70 border border-emerald-200 space-y-3">
              <div className="text-[11px] font-bold text-emerald-800 flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5" /> IAM Role / Cross-Account AssumeRole (Ready for Future STS Role Access)
              </div>
              <div>
                <label className="block font-bold text-slate-700 mb-1">IAM Role ARN <span className="text-red-500">*</span></label>
                <input required value={accountForm.role_arn} onChange={(e) => setAccountForm({ ...accountForm, role_arn: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white font-mono" placeholder="arn:aws:iam::123456789012:role/SecurityAuditRole" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-bold text-slate-700 mb-1">External ID</label>
                  <input value={accountForm.external_id} onChange={(e) => setAccountForm({ ...accountForm, external_id: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white font-mono" placeholder="Recommended for confused-deputy protection" />
                </div>
                <div>
                  <label className="block font-bold text-slate-700 mb-1">Role Session Name</label>
                  <input value={accountForm.role_session_name} onChange={(e) => setAccountForm({ ...accountForm, role_session_name: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white font-mono" />
                </div>
              </div>
            </div>
          )}

          <div>
            <label className="block font-bold text-slate-700 mb-1">Default Regions to Scan <span className="text-red-500">*</span></label>
            <RegionMultiPicker regions={regions} selected={accountForm.regions} onChange={(next) => setAccountForm({ ...accountForm, regions: next })} />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setAccountModal({ open: false, editing: null })} className="px-3.5 py-2 rounded-lg border border-slate-300 font-semibold">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 text-white font-bold hover:bg-indigo-700">
              {accountModal.editing ? 'Update Account' : 'Save AWS Account'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
