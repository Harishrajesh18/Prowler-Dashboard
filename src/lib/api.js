const TOKEN_KEY = 'prowler_hub_token';

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || '';
}

export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export async function apiFetch(path, options = {}) {
  const token = getToken();
  const headers = { ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (!(options.body instanceof FormData) && options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(path, {
    ...options,
    headers,
    body: options.body instanceof FormData ? options.body : options.body ? JSON.stringify(options.body) : undefined,
  });

  if (res.status === 401 && !path.includes('/auth/login')) {
    setToken('');
    window.dispatchEvent(new Event('prowler-auth-expired'));
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

export function buildDownloadUrl(path, inline = false) {
  const token = encodeURIComponent(getToken());
  const sep = path.includes('?') ? '&' : '?';
  return `${path}${sep}token=${token}${inline ? '&inline=1' : ''}`;
}

export function formatDate(iso) {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export const AUTH_METHOD_LABELS = {
  IAM_USER: 'IAM User',
  CENTRALIZED_IAM_USER: 'Centralized IAM User',
  IAM_ROLE: 'IAM Role',
};

export const ROLE_LABELS = {
  ADMIN: 'Admin',
  ANALYST: 'Security Analyst',
  VIEWER: 'Viewer',
};
