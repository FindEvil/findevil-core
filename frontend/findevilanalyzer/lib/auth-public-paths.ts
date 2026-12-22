/** Public auth pages that must load for signed-out users (SSO finish + refusal). */
export function isPublicAuthPath(pathname: string): boolean {
  return (
    pathname.startsWith('/login') ||
    pathname === '/setup' ||
    pathname.startsWith('/setup/') ||
    pathname === '/enterprise/sso/callback' ||
    pathname.startsWith('/enterprise/sso/callback/') ||
    pathname === '/enterprise/sso/no-access' ||
    pathname.startsWith('/enterprise/sso/no-access/')
  );
}
