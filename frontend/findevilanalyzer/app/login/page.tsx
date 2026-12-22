'use client';

import { Suspense, useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { FindEvilBrandBadge } from '@/components/FindEvilLogo';
import { safeReturnPath, setTokens } from '@/lib/auth';
import { isFirstRunAvailable } from '@/lib/first-run';
import { LoginSsoExtras, useAuthConfig } from '@/lib/login/sso-extras';

function OrDivider() {
  return (
    <div className="relative flex items-center gap-3 py-1" role="separator" aria-label="or">
      <div className="h-px flex-1 bg-border" />
      <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">or</span>
      <div className="h-px flex-1 bg-border" />
    </div>
  );
}

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [hydrated, setHydrated] = useState(false);
  const config = useAuthConfig();
  const ssoVisible = Boolean(config?.sso_enabled && (config.providers?.length ?? 0) > 0);
  const showPasswordForm = !config || config.password_login_mode !== 'admins_only';
  const authConfigPending = config === null;

  useEffect(() => {
    setHydrated(true);
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch('/api/first-run/');
        const body = await res.json().catch(() => null);
        if (!cancelled && isFirstRunAvailable(res.status, body)) {
          router.replace('/setup');
        }
      } catch {
        // Stay on sign-in when the API cannot be reached.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [router]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const trimmedUsername = username.trim();
      const res = await fetch('/api/token/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: trimmedUsername, password }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        if (res.status === 404) {
          setError(
            'Login API not found (404). Use URL /api/token/ or /api/token and ensure Django is running.',
          );
          return;
        }
        setError(
          (typeof data.detail === 'string' ? data.detail : null) ||
            (Array.isArray(data.detail) ? data.detail[0] : null) ||
            (typeof data === 'object' && data !== null && 'non_field_errors' in data
              ? String((data as { non_field_errors?: string[] }).non_field_errors?.[0])
              : 'Invalid username or password'),
        );
        return;
      }
      const data = (await res.json()) as { access: string; refresh: string };
      setTokens(data.access, data.refresh);
      const dest = safeReturnPath(searchParams?.get('next'));
      router.replace(dest);
      router.refresh();
    } catch {
      setError('Could not reach the server.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      data-testid="login-card"
      className="w-full max-w-[400px] space-y-6 rounded-xl border bg-card p-8 shadow-sm"
    >
      <div className="flex flex-col items-center gap-3 text-center">
        <FindEvilBrandBadge className="size-12 rounded-xl" markClassName="size-9" />
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Find Evil</h1>
          <p className="text-sm text-muted-foreground">Sign in to continue</p>
        </div>
      </div>

      {authConfigPending ? (
        <div
          className="h-10 w-full animate-pulse rounded border border-border bg-muted/40"
          aria-hidden
        />
      ) : ssoVisible && config ? (
        <LoginSsoExtras providers={config.providers} />
      ) : null}

      {ssoVisible && showPasswordForm ? <OrDivider /> : null}

      {showPasswordForm ? (
        <form
          onSubmit={handleSubmit}
          data-hydrated={hydrated ? 'true' : 'false'}
          className="space-y-4"
        >
          {!ssoVisible && !authConfigPending ? (
            <p className="text-center text-sm text-muted-foreground">Sign in with your username</p>
          ) : null}
          <div className="space-y-2">
            <Label htmlFor="username" className="text-muted-foreground">
              Username
            </Label>
            <Input
              id="username"
              name="username"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="password" className="text-muted-foreground">
              Password
            </Label>
            <Input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          {error && <p className="text-sm text-destructive">{error}</p>}
          <Button
            type="submit"
            variant={ssoVisible ? 'outline' : 'default'}
            className="w-full"
            disabled={loading || !hydrated}
          >
            {loading ? 'Signing in…' : 'Sign in with username'}
          </Button>
        </form>
      ) : ssoVisible ? (
        <p className="text-center text-xs text-muted-foreground">
          Password sign-in is limited to break-glass administrators. Contact Ryan if you need local
          admin access.
        </p>
      ) : null}
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="w-full max-w-[400px] rounded-xl border bg-card p-8 text-sm text-muted-foreground">
          Loading…
        </div>
      }
    >
      <LoginForm />
    </Suspense>
  );
}
