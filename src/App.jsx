import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  LayoutDashboard,
  Radar,
  Wrench,
  History,
  FileDown,
  Settings2,
  LogOut,
  ExternalLink,
  Download,
  X,
  Sun,
  Moon,
  Bell,
  CheckCheck,
} from 'lucide-react';
import { apiFetch, getToken, setToken, formatDate, ROLE_LABELS } from './lib/api.js';
import LoginView from './components/LoginView.jsx';
import SummaryDashboard from './components/SummaryDashboard.jsx';
import ScanDashboard from './components/ScanDashboard.jsx';
import RemediationTracker from './components/RemediationTracker.jsx';
import ReportHistoryDashboard from './components/ReportHistoryDashboard.jsx';
import ReportsHub from './components/ReportsHub.jsx';
import AdminPortal from './components/AdminPortal.jsx';
import { Toast } from './components/ui.jsx';

export default function App() {
  const [user, setUser] = useState(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [activeTab, setActiveTab] = useState('summary');
  const [adminSubTab, setAdminSubTab] = useState('overview');
  const [regions, setRegions] = useState([]);
  const [prowlerStatus, setProwlerStatus] = useState({ installed: false, version: null, bin: null });
  const [toast, setToast] = useState(null);
  const [preview, setPreview] = useState(null);
  const [theme, setTheme] = useState(() => localStorage.getItem('prowler_hub_theme') || 'light');
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [bellOpen, setBellOpen] = useState(false);
  const bellRef = useRef(null);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') root.classList.add('dark');
    else root.classList.remove('dark');
    localStorage.setItem('prowler_hub_theme', theme);
  }, [theme]);

  const toggleTheme = () => setTheme((t) => (t === 'dark' ? 'light' : 'dark'));

  useEffect(() => {
    function handleOutside(e) {
      if (bellRef.current && !bellRef.current.contains(e.target)) setBellOpen(false);
    }
    if (bellOpen) document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, [bellOpen]);

  const notify = useCallback((message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => {
      setToast((cur) => (cur?.message === message ? null : cur));
    }, 4500);
  }, []);

  const loadNotifications = useCallback(async () => {
    try {
      const res = await apiFetch('/api/notifications');
      setNotifications(res.notifications || []);
      setUnreadCount(res.unread_count || 0);
    } catch {
      // silent
    }
  }, []);

  const loadBootstrap = useCallback(async () => {
    try {
      const [regRes, sysRes] = await Promise.all([
        apiFetch('/api/meta/regions'),
        apiFetch('/api/meta/system-status'),
      ]);
      setRegions(regRes.regions || []);
      setProwlerStatus({
        installed: Boolean(sysRes.prowler_installed),
        version: sysRes.prowler_version || null,
        bin: sysRes.prowler_bin || null,
      });
      await loadNotifications();
    } catch {
      // handled silently
    }
  }, [loadNotifications]);

  useEffect(() => {
    if (!user) return;
    const timer = setInterval(loadNotifications, 20000);
    return () => clearInterval(timer);
  }, [user, loadNotifications]);

  const markNotificationRead = async (n) => {
    try {
      await apiFetch(`/api/notifications/${n.id}/read`, { method: 'POST' });
      await loadNotifications();
      setBellOpen(false);
      if (n.type === 'VALIDATION_REQUEST' && user.role === 'ADMIN') {
        setAdminSubTab('validations');
        setActiveTab('admin');
      } else if (n.type === 'VALIDATION_COMPLETED' || n.type === 'VALIDATION_REJECTED') {
        setActiveTab('tracker');
      }
    } catch {
      // silent
    }
  };

  const markAllRead = async () => {
    try {
      await apiFetch('/api/notifications/read-all', { method: 'POST' });
      await loadNotifications();
    } catch {
      // silent
    }
  };

  useEffect(() => {
    const onExpired = () => setUser(null);
    window.addEventListener('prowler-auth-expired', onExpired);

    const token = getToken();
    if (!token) {
      setCheckingAuth(false);
      return () => window.removeEventListener('prowler-auth-expired', onExpired);
    }

    apiFetch('/api/auth/me')
      .then((res) => {
        setUser(res.user);
        return loadBootstrap();
      })
      .catch(() => {
        setToken('');
        setUser(null);
      })
      .finally(() => setCheckingAuth(false));

    return () => window.removeEventListener('prowler-auth-expired', onExpired);
  }, [loadBootstrap]);

  const handleLogin = async (loggedInUser) => {
    setUser(loggedInUser);
    setActiveTab('summary');
    await loadBootstrap();
    notify(`Welcome back, ${loggedInUser.name}!`);
  };

  const handleLogout = () => {
    setToken('');
    setUser(null);
    setPreview(null);
  };

  const openPreview = (title, inlineUrl, downloadUrl) => {
    setPreview({ title, inlineUrl, downloadUrl });
  };

  if (checkingAuth) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 text-sm font-semibold text-slate-500">
        Initializing Shellkode Security Audit...
      </div>
    );
  }

  if (!user) {
    return <LoginView onLogin={handleLogin} theme={theme} onToggleTheme={toggleTheme} />;
  }

  const navItems = [
    { id: 'summary', label: 'Summary Dashboard', icon: LayoutDashboard },
    { id: 'scans', label: 'Scan Dashboard', icon: Radar },
    { id: 'tracker', label: 'Remediation Tracker', icon: Wrench },
    ...(user.role === 'ADMIN' || user.role === 'ANALYST'
      ? [{ id: 'history', label: 'Report History', icon: History }]
      : []),
    { id: 'reports', label: 'Reports & Downloads', icon: FileDown },
    ...(user.role === 'ADMIN' ? [{ id: 'admin', label: 'Admin Portal', icon: Settings2 }] : []),
  ];

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col">
      {/* Top Navigation */}
      <header className="sticky top-0 z-30 bg-white border-b border-slate-200 shadow-xs">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2.5">
              <img
                src="/shellkode-icon.png"
                alt="Shellkode"
                className="w-9 h-9 rounded-full object-contain shrink-0"
              />
              <div className="leading-tight">
                <div className="font-extrabold text-slate-900 text-sm tracking-tight">Shellkode Security Audit</div>
                <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider">AWS Security Portal</div>
              </div>
            </div>

            <nav className="hidden md:flex items-center gap-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => setActiveTab(item.id)}
                    className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-bold transition ${
                      active ? 'bg-indigo-50 text-indigo-700 border border-indigo-200' : 'text-slate-600 hover:bg-slate-100 border border-transparent'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    {item.label}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-2.5">
            {/* Dark / Light Theme Toggle */}
            <button
              onClick={toggleTheme}
              title={theme === 'dark' ? 'Switch to Light Theme' : 'Switch to Dark Theme'}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 transition"
            >
              {theme === 'dark' ? <Sun className="w-3.5 h-3.5 text-amber-400" /> : <Moon className="w-3.5 h-3.5 text-indigo-600" />}
              <span className="hidden lg:inline">{theme === 'dark' ? 'Light' : 'Dark'}</span>
            </button>

            {/* Notifications Bell */}
            <div className="relative" ref={bellRef}>
              <button
                onClick={() => setBellOpen((o) => !o)}
                title="Validation & Scan Notifications"
                className="relative p-2 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-slate-700 transition"
              >
                <Bell className="w-4 h-4" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1.5 -right-1.5 min-w-[18px] h-[18px] px-1 rounded-full bg-red-600 text-white text-[10px] font-extrabold flex items-center justify-center">
                    {unreadCount}
                  </span>
                )}
              </button>

              {bellOpen && (
                <div className="absolute right-0 mt-2 w-80 sm:w-96 bg-white rounded-xl border border-slate-200 shadow-2xl z-50 overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
                    <span className="text-xs font-bold text-slate-900">Notifications ({unreadCount} unread)</span>
                    {unreadCount > 0 && (
                      <button onClick={markAllRead} className="inline-flex items-center gap-1 text-[11px] font-semibold text-indigo-600 hover:underline">
                        <CheckCheck className="w-3.5 h-3.5" /> Mark all read
                      </button>
                    )}
                  </div>
                  <div className="max-h-80 overflow-y-auto divide-y divide-slate-100 scrollbar-thin">
                    {notifications.length === 0 ? (
                      <div className="px-4 py-8 text-center text-xs text-slate-400">No notifications yet.</div>
                    ) : (
                      notifications.map((n) => (
                        <button
                          key={n.id}
                          onClick={() => markNotificationRead(n)}
                          className={`w-full text-left px-4 py-3 hover:bg-slate-50 transition ${!n.is_read ? 'bg-indigo-50/70' : ''}`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span className="text-xs font-bold text-slate-900">{n.title}</span>
                            {!n.is_read && <span className="w-2 h-2 rounded-full bg-indigo-600 shrink-0 mt-1" />}
                          </div>
                          <p className="text-[11px] text-slate-600 mt-0.5 leading-relaxed">{n.message}</p>
                          <div className="text-[10px] text-slate-400 mt-1">{formatDate(n.created_at)}</div>
                        </button>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            <div className="text-right hidden sm:block pl-1">
              <div className="text-xs font-bold text-slate-900">{user.name}</div>
              <div className="text-[10px] font-semibold text-indigo-600 uppercase">{ROLE_LABELS[user.role] || user.role}</div>
            </div>
            <button
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-red-50 hover:text-red-700 hover:border-red-200 text-xs font-semibold text-slate-700 transition"
            >
              <LogOut className="w-3.5 h-3.5" />
              Logout
            </button>
          </div>
        </div>

        {/* Mobile Nav */}
        <div className="md:hidden flex items-center gap-1 px-4 pb-2 overflow-x-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-bold whitespace-nowrap ${
                  active ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600'
                }`}
              >
                <Icon className="w-3 h-3" />
                {item.label}
              </button>
            );
          })}
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-[1440px] w-full mx-auto px-4 sm:px-6 py-6">
        {activeTab === 'summary' && <SummaryDashboard onNotify={notify} onOpenPreview={openPreview} />}
        {activeTab === 'scans' && (
          <ScanDashboard
            user={user}
            regions={regions}
            prowlerStatus={prowlerStatus}
            onNotify={notify}
            onOpenPreview={openPreview}
          />
        )}
        {activeTab === 'tracker' && (
          <RemediationTracker
            user={user}
            onNotify={notify}
            onNotificationsChanged={loadNotifications}
          />
        )}
        {activeTab === 'history' && (user.role === 'ADMIN' || user.role === 'ANALYST') && (
          <ReportHistoryDashboard onNotify={notify} />
        )}
        {activeTab === 'reports' && <ReportsHub onNotify={notify} onOpenPreview={openPreview} />}
        {activeTab === 'admin' && user.role === 'ADMIN' && (
          <AdminPortal
            user={user}
            regions={regions}
            initialSubTab={adminSubTab}
            onNotify={notify}
            onNotificationsChanged={loadNotifications}
          />
        )}
      </main>

      {/* In-App HTML Report Preview Modal */}
      {preview && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 backdrop-blur-[2px] p-4">
          <div className="bg-white rounded-2xl shadow-2xl border border-slate-200 w-full max-w-[1320px] h-[90vh] flex flex-col overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 bg-slate-900 text-white">
              <div className="font-bold text-sm truncate pr-4">{preview.title}</div>
              <div className="flex items-center gap-2 shrink-0">
                <a
                  href={preview.inlineUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-xs font-semibold"
                >
                  <ExternalLink className="w-3.5 h-3.5" /> Open Tab
                </a>
                <a
                  href={preview.downloadUrl}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-500 hover:bg-indigo-600 text-xs font-bold"
                >
                  <Download className="w-3.5 h-3.5" /> Download HTML
                </a>
                <button onClick={() => setPreview(null)} className="p-1.5 rounded-lg hover:bg-white/20">
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <iframe
              title={preview.title}
              src={preview.inlineUrl}
              className="flex-1 w-full bg-slate-50 border-0"
              sandbox="allow-scripts allow-same-origin"
            />
          </div>
        </div>
      )}

      <Toast toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
