import { clearAuth, getAccessToken, getRefreshToken, loginUrlWithReturn, setTokens } from './auth';

let refreshInFlight: Promise<boolean> | null = null;

/**
 * When set (e.g. Docker dev), call Django directly so large multipart uploads skip Next.js (~10MB proxy buffer).
 * A Next dev server on port 3000 also 308-redirects `/api/.../` and drops the create-organization POST,
 * so localhost:3000 calls Django on port 8000 even when the env var was not inlined.
 */
function resolveApiUrl(url: string): string {
  let base = process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, '') ?? '';
  if (
    !base &&
    typeof window !== 'undefined' &&
    (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') &&
    window.location.port === '3000' &&
    url.startsWith('/api/')
  ) {
    base = 'http://localhost:8000';
  }
  if (!base || !url.startsWith('/api/')) {
    return url;
  }
  return `${base}${url}`;
}

async function refreshAccessToken(): Promise<boolean> {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    const refresh = getRefreshToken();
    if (!refresh) return false;
    try {
      const res = await fetch(resolveApiUrl('/api/token/refresh/'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh }),
      });
      if (!res.ok) return false;
      const data = (await res.json()) as { access: string };
      setTokens(data.access, refresh);
      return true;
    } catch {
      return false;
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

function isTokenUrl(url: string): boolean {
  const path = (() => {
    if (url.startsWith('http://') || url.startsWith('https://')) {
      try {
        return new URL(url).pathname;
      } catch {
        return url;
      }
    }
    return url;
  })();
  return (
    path === '/api/token' ||
    path === '/api/token/' ||
    path.startsWith('/api/token/refresh')
  );
}

/**
 * Fetch a same-origin Django API path (e.g. `/api/organizations/`). Adds Bearer token and refreshes on 401 once.
 */
export async function apiFetch(url: string, init?: RequestInit): Promise<Response> {
  const target = resolveApiUrl(url);
  const headers = new Headers(init?.headers);
  if (!isTokenUrl(url)) {
    const access = getAccessToken();
    if (access) headers.set('Authorization', `Bearer ${access}`);
  }

  let res = await fetch(target, { ...init, headers });

  if (res.status === 401 && !isTokenUrl(url)) {
    const ok = await refreshAccessToken();
    if (ok) {
      const retryHeaders = new Headers(init?.headers);
      const access = getAccessToken();
      if (access) retryHeaders.set('Authorization', `Bearer ${access}`);
      res = await fetch(target, { ...init, headers: retryHeaders });
    } else if (typeof window !== 'undefined') {
      clearAuth();
      if (!window.location.pathname.startsWith('/login')) {
        window.location.href = loginUrlWithReturn();
      }
    }
  }

  return res;
}

export interface UploadProgressEvent {
  loaded: number;
  total: number;
  percent: number;
}

/**
 * Multipart upload with byte progress (fetch does not expose upload progress).
 */
export function uploadWithProgress(
  url: string,
  formData: FormData,
  onProgress?: (event: UploadProgressEvent) => void
): Promise<Response> {
  const target = resolveApiUrl(url);

  const send = (accessToken: string | null): Promise<Response> =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", target);

      if (accessToken && !isTokenUrl(url)) {
        xhr.setRequestHeader("Authorization", `Bearer ${accessToken}`);
      }

      xhr.upload.onprogress = (event) => {
        if (!onProgress) return;
        const total = event.lengthComputable ? event.total : 0;
        const percent =
          event.lengthComputable && total > 0
            ? Math.round((event.loaded / total) * 100)
            : 0;
        onProgress({ loaded: event.loaded, total, percent });
      };

      xhr.onload = () => {
        const headers = new Headers();
        xhr
          .getAllResponseHeaders()
          .trim()
          .split(/[\r\n]+/)
          .forEach((line) => {
            const parts = line.split(": ");
            const key = parts.shift();
            if (key) headers.set(key, parts.join(": "));
          });
        resolve(
          new Response(xhr.responseText, {
            status: xhr.status,
            statusText: xhr.statusText,
            headers,
          })
        );
      };

      xhr.onerror = () => reject(new Error("Upload failed"));
      xhr.onabort = () => reject(new Error("Upload aborted"));
      xhr.send(formData);
    });

  return (async () => {
    let access = getAccessToken();
    let res = await send(access);

    if (res.status === 401 && !isTokenUrl(url)) {
      const ok = await refreshAccessToken();
      if (ok) {
        access = getAccessToken();
        res = await send(access);
      } else if (typeof window !== "undefined") {
        clearAuth();
        if (!window.location.pathname.startsWith("/login")) {
          window.location.href = loginUrlWithReturn();
        }
      }
    }

    return res;
  })();
}
