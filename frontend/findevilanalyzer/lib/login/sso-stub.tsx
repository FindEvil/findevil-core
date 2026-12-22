'use client';

/** Core edition stub — no SSO UI (enterprise tree is absent from Core images). */
export function LoginSsoExtras(props: {
  providers?: { id: string; display_name: string; start_path: string }[];
}) {
  void props;
  return null;
}

export function useAuthConfig(): {
  sso_enabled: boolean;
  password_login_mode: 'all' | 'admins_only';
  providers: { id: string; display_name: string; start_path: string }[];
} | null {
  return {
    sso_enabled: false,
    password_login_mode: 'all',
    providers: [],
  };
}

export function usePasswordFormVisible() {
  return true;
}
