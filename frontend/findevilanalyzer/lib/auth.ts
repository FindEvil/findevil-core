const ACCESS_KEY = 'auth_access_token';
const REFRESH_KEY = 'auth_refresh_token';
const COOKIE_NAME = 'fa_logged_in';
const COOKIE_MAX_AGE_SEC = 60 * 60 * 24 * 7;

/** Read token from localStorage, migrating legacy sessionStorage entries once. */
function readStoredToken(key: string): string | null {
  if (typeof window === 'undefined') return null;
  const fromLocal = localStorage.getItem(key);
  if (fromLocal) return fromLocal;
  const fromSession = sessionStorage.getItem(key);
  if (fromSession) {
    localStorage.setItem(key, fromSession);
    sessionStorage.removeItem(key);
    return fromSession;
  }
  return null;
}

function writeStoredToken(key: string, value: string): void {
  localStorage.setItem(key, value);
  sessionStorage.removeItem(key);
}

function removeStoredToken(key: string): void {
  localStorage.removeItem(key);
  sessionStorage.removeItem(key);
}

/** Allow only same-app relative paths after login (blocks open redirects). */
export function safeReturnPath(next: string | null | undefined): string {
  if (!next) return '/';
  const trimmed = next.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//')) return '/';
  if (trimmed.startsWith('/login')) return '/';
  return trimmed;
}

/** Build /login with ?next= so post-auth navigation returns to the intended page. */
export function loginUrlWithReturn(returnPath?: string): string {
  const raw =
    returnPath ||
    (typeof window !== 'undefined'
      ? `${window.location.pathname}${window.location.search}`
      : '/');
  const safe = safeReturnPath(raw);
  if (safe === '/') return '/login';
  return `/login?next=${encodeURIComponent(safe)}`;
}

export function getAccessToken(): string | null {
  return readStoredToken(ACCESS_KEY);
}

export function getRefreshToken(): string | null {
  return readStoredToken(REFRESH_KEY);
}

export function setTokens(access: string, refresh: string): void {
  if (typeof window === 'undefined') return;
  writeStoredToken(ACCESS_KEY, access);
  writeStoredToken(REFRESH_KEY, refresh);
  document.cookie = `${COOKIE_NAME}=1; path=/; max-age=${COOKIE_MAX_AGE_SEC}; SameSite=Lax`;
}

export function clearAuth(): void {
  if (typeof window === 'undefined') return;
  removeStoredToken(ACCESS_KEY);
  removeStoredToken(REFRESH_KEY);
  document.cookie = `${COOKIE_NAME}=; path=/; max-age=0`;
  window.dispatchEvent(new Event('findevil-auth-cleared'));
}
