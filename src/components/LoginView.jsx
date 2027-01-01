import React, { useState, useEffect } from 'react';
import { Lock, Mail, ArrowRight, Sun, Moon, ArrowLeft, KeyRound, CheckCircle2, AlertTriangle, User } from 'lucide-react';
import { apiFetch, setToken } from '../lib/api.js';

export default function LoginView({ onLogin, theme, onToggleTheme }) {
  const [view, setView] = useState('login'); // 'login' | 'forgot' | 'reset'
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [identifier, setIdentifier] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [tokenCheck, setTokenCheck] = useState({ checking: false, valid: false, error: '', expiresAt: '' });
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  // Auto-open Reset Password view if URL contains ?reset_token=...
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const token = params.get('reset_token');
    if (!token) return;
    setResetToken(token);
    setView('reset');
    setTokenCheck({ checking: true, valid: false, error: '', expiresAt: '' });
    apiFetch(`/api/auth/reset-password/verify?token=${encodeURIComponent(token)}`)
      .then((res) => {
        setTokenCheck({ checking: false, valid: Boolean(res.valid), error: '', expiresAt: res.expires_at || '' });
      })
      .catch((err) => {
        setTokenCheck({ checking: false, valid: false, error: err.message || 'Invalid or expired reset link.', expiresAt: '' });
      });
  }, []);

  const goToLogin = (keepSuccess = '') => {
    setError('');
    setSuccess(keepSuccess);
    setNewPassword('');
    setConfirmPassword('');
    setView('login');
    if (window.location.search.includes('reset_token')) {
      const url = new URL(window.location.href);
      url.searchParams.delete('reset_token');
      window.history.replaceState({}, '', url.pathname + url.search + url.hash);
    }
  };

  const handleLoginSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');
    setLoading(true);
    try {
      const res = await apiFetch('/api/auth/login', {
        method: 'POST',
        body: { email, password },
      });
      setToken(res.token);
      onLogin(res.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleForgotSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');
    setLoading(true);
    try {
      const res = await apiFetch('/api/auth/forgot-password', {
        method: 'POST',
        body: { identifier },
      });
      setSuccess(
        res.message ||
          'If an active account matches that username or email address, a password reset link has been sent to the registered email address.'
      );
      setIdentifier('');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleResetSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');
    if (newPassword.length < 8) {
      setError('Password must be at least 8 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Password and confirmation do not match.');
      return;
    }
    setLoading(true);
    try {
      const res = await apiFetch('/api/auth/reset-password', {
        method: 'POST',
        body: { token: resetToken, password: newPassword, confirm_password: confirmPassword },
      });
      goToLogin(res.message || 'Password reset successfully. Please sign in with your new password.');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4 relative overflow-hidden">
      {onToggleTheme && (
        <button
          type="button"
          onClick={onToggleTheme}
          className="absolute top-4 right-4 z-20 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs font-semibold border border-white/15 transition"
        >
          {theme === 'dark' ? <Sun className="w-3.5 h-3.5 text-amber-300" /> : <Moon className="w-3.5 h-3.5 text-indigo-200" />}
          {theme === 'dark' ? 'Light Theme' : 'Dark Theme'}
        </button>
      )}
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_rgba(79,70,229,0.28),_transparent_60%)] pointer-events-none" />
      <div className="w-full max-w-md relative z-10">
        <div className="text-center mb-7">
          <div className="logo-pill inline-flex items-center justify-center px-6 py-3 rounded-2xl shadow-lg shadow-sky-500/20 mb-4">
            <img src="/shellkode-logo.png" alt="Shellkode" className="h-9 w-auto object-contain" />
          </div>
          <h1 className="text-2xl font-extrabold text-white tracking-tight">Shellkode Security Audit</h1>
          <p className="text-sm text-slate-400 mt-1">Multi-Client AWS Security Posture &amp; Automated Reporting</p>
        </div>

        <div className="bg-white rounded-2xl shadow-2xl border border-slate-200 p-7">
          {view === 'login' && (
            <>
              <h2 className="text-lg font-bold text-slate-900 mb-1">Sign in to Portal</h2>
              <p className="text-xs text-slate-500 mb-5">Access client security dashboards, scheduled scans, and report downloads.</p>

              {success && (
                <div className="mb-4 px-3 py-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs font-semibold text-emerald-700 flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{success}</span>
                </div>
              )}
              {error && (
                <div className="mb-4 px-3 py-2.5 rounded-lg bg-red-50 border border-red-200 text-xs font-semibold text-red-700">
                  {error}
                </div>
              )}

              <form onSubmit={handleLoginSubmit} className="space-y-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Email Address</label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 focus:border-indigo-500"
                      placeholder="Enter your email address"
                    />
                  </div>
                </div>
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="block text-xs font-semibold text-slate-700">Password</label>
                    <button
                      type="button"
                      onClick={() => { setError(''); setSuccess(''); setView('forgot'); }}
                      className="text-xs font-semibold text-indigo-600 hover:text-indigo-700 hover:underline"
                    >
                      Forgot Password?
                    </button>
                  </div>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                    <input
                      type="password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 focus:border-indigo-500"
                      placeholder="••••••••"
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-bold flex items-center justify-center gap-2 transition disabled:opacity-60"
                >
                  {loading ? 'Signing in...' : 'Sign In'}
                  <ArrowRight className="w-4 h-4" />
                </button>
              </form>
            </>
          )}

          {view === 'forgot' && (
            <>
              <h2 className="text-lg font-bold text-slate-900 mb-1">Forgot Password</h2>
              <p className="text-xs text-slate-500 mb-5">
                Enter your username or registered email address to receive a single-use password reset link.
              </p>

              {success && (
                <div className="mb-4 px-3 py-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs font-semibold text-emerald-700 flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{success}</span>
                </div>
              )}
              {error && (
                <div className="mb-4 px-3 py-2.5 rounded-lg bg-red-50 border border-red-200 text-xs font-semibold text-red-700">
                  {error}
                </div>
              )}

              <form onSubmit={handleForgotSubmit} className="space-y-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Username or Registered Email</label>
                  <div className="relative">
                    <User className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                    <input
                      type="text"
                      required
                      value={identifier}
                      onChange={(e) => setIdentifier(e.target.value)}
                      className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 focus:border-indigo-500"
                      placeholder="name or email@company.com"
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-bold flex items-center justify-center gap-2 transition disabled:opacity-60"
                >
                  {loading ? 'Sending Reset Link...' : 'Send Reset Link'}
                  <Mail className="w-4 h-4" />
                </button>
              </form>

              <button
                type="button"
                onClick={() => goToLogin('')}
                className="mt-4 w-full inline-flex items-center justify-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-indigo-600"
              >
                <ArrowLeft className="w-3.5 h-3.5" /> Back to Sign In
              </button>
            </>
          )}

          {view === 'reset' && (
            <>
              <h2 className="text-lg font-bold text-slate-900 mb-1 flex items-center gap-2">
                <KeyRound className="w-5 h-5 text-indigo-600" /> Set New Password
              </h2>
              <p className="text-xs text-slate-500 mb-5">
                Choose a new password (minimum 8 characters). This link can only be used once.
              </p>

              {tokenCheck.checking ? (
                <div className="py-6 text-center text-xs font-semibold text-slate-500">Verifying reset link...</div>
              ) : !tokenCheck.valid ? (
                <div className="space-y-4">
                  <div className="px-3.5 py-3 rounded-lg bg-red-50 border border-red-200 text-xs font-semibold text-red-700 flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{tokenCheck.error || 'This password reset link is invalid or has expired.'}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => { setError(''); setSuccess(''); setView('forgot'); }}
                    className="w-full py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-bold"
                  >
                    Request a New Reset Link
                  </button>
                  <button
                    type="button"
                    onClick={() => goToLogin('')}
                    className="w-full inline-flex items-center justify-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-indigo-600"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" /> Back to Sign In
                  </button>
                </div>
              ) : (
                <form onSubmit={handleResetSubmit} className="space-y-4">
                  {error && (
                    <div className="px-3 py-2.5 rounded-lg bg-red-50 border border-red-200 text-xs font-semibold text-red-700">
                      {error}
                    </div>
                  )}
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">New Password (min 8 chars)</label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                      <input
                        type="password"
                        required
                        minLength={8}
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 focus:border-indigo-500"
                        placeholder="Enter new password"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">Confirm New Password</label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                      <input
                        type="password"
                        required
                        minLength={8}
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 focus:border-indigo-500"
                        placeholder="Re-enter new password"
                      />
                    </div>
                  </div>
                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-bold flex items-center justify-center gap-2 transition disabled:opacity-60"
                  >
                    {loading ? 'Updating Password...' : 'Reset Password'}
                    <CheckCircle2 className="w-4 h-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => goToLogin('')}
                    className="w-full inline-flex items-center justify-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-indigo-600"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" /> Cancel
                  </button>
                </form>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
