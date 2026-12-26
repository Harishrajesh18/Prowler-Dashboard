import React, { useState, useEffect } from 'react';
import { BarChart3, Building2, CalendarClock, Mail, Users, ShieldCheck } from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import AdminOverviewTab from './admin/AdminOverviewTab.jsx';
import ClientsAccountsTab from './admin/ClientsAccountsTab.jsx';
import SchedulesTab from './admin/SchedulesTab.jsx';
import { NotificationsTab, UsersRolesTab } from './admin/NotificationsUsersTab.jsx';
import ValidationRequestsTab from './admin/ValidationRequestsTab.jsx';

export default function AdminPortal({ user, regions, initialSubTab = 'overview', onNotify, onNotificationsChanged }) {
  const [subTab, setSubTab] = useState(initialSubTab);
  const [overview, setOverview] = useState(null);
  const [clients, setClients] = useState([]);
  const [accounts, setAccounts] = useState([]);
  const [profiles, setProfiles] = useState([]);
  const [schedules, setSchedules] = useState([]);
  const [pendingValidationCount, setPendingValidationCount] = useState(0);

  useEffect(() => {
    if (initialSubTab) setSubTab(initialSubTab);
  }, [initialSubTab]);

  const loadAll = async () => {
    try {
      const [ovRes, cliRes, accRes, profRes, schRes, vrRes] = await Promise.all([
        apiFetch('/api/dashboard/admin-overview'),
        apiFetch('/api/clients'),
        apiFetch('/api/accounts'),
        apiFetch('/api/centralized-profiles'),
        apiFetch('/api/schedules'),
        apiFetch('/api/validation-requests'),
      ]);
      setOverview(ovRes);
      setClients(cliRes.clients || []);
      setAccounts(accRes.accounts || []);
      setProfiles(profRes.profiles || []);
      setSchedules(schRes.schedules || []);
      setPendingValidationCount((vrRes.requests || []).filter((r) => r.status === 'PENDING').length);
    } catch (err) {
      onNotify(err.message, 'error');
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const tabs = [
    { id: 'overview', label: 'Client Risk Chart', icon: BarChart3 },
    { id: 'validations', label: 'Validation Requests', icon: ShieldCheck, badge: pendingValidationCount },
    { id: 'clients', label: 'Clients & Accounts', icon: Building2 },
    { id: 'schedules', label: 'Schedule Management', icon: CalendarClock },
    { id: 'notifications', label: 'Admin Email Ack', icon: Mail },
    { id: 'users', label: 'Users & Roles', icon: Users },
  ];

  return (
    <div className="space-y-5">
      <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-xs flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-extrabold text-slate-900">Admin Portal</h1>
          <p className="text-xs text-slate-500">Overall client risk analytics, credentials, schedules, email acknowledgements, and RBAC user management.</p>
        </div>
        <div className="flex items-center gap-1.5 flex-wrap">
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = subTab === t.id;
            return (
              <button
                key={t.id}
                onClick={() => setSubTab(t.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-bold transition ${
                  active ? 'bg-slate-900 dark:bg-indigo-600 text-white shadow-xs' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {t.label}
                {t.badge > 0 && (
                  <span className="ml-1 px-1.5 py-0.2 rounded-full bg-amber-500 text-slate-950 text-[10px] font-extrabold">
                    {t.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {subTab === 'overview' && <AdminOverviewTab overview={overview} />}
      {subTab === 'validations' && (
        <ValidationRequestsTab
          onNotify={onNotify}
          onNotificationsChanged={() => {
            loadAll();
            if (onNotificationsChanged) onNotificationsChanged();
          }}
        />
      )}
      {subTab === 'clients' && (
        <ClientsAccountsTab
          clients={clients}
          accounts={accounts}
          profiles={profiles}
          regions={regions}
          onRefresh={loadAll}
          onNotify={onNotify}
        />
      )}
      {subTab === 'schedules' && (
        <SchedulesTab
          schedules={schedules}
          clients={clients}
          accounts={accounts}
          onRefresh={loadAll}
          onNotify={onNotify}
        />
      )}
      {subTab === 'notifications' && <NotificationsTab onNotify={onNotify} />}
      {subTab === 'users' && <UsersRolesTab clients={clients} currentUser={user} onNotify={onNotify} />}
    </div>
  );
}
