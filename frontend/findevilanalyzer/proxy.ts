import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { isPublicAuthPath } from '@/lib/auth-public-paths';

export { isPublicAuthPath };

function loginRedirect(request: NextRequest): NextResponse {
  const loginUrl = new URL('/login', request.url);
  const pathname = request.nextUrl.pathname;
  const search = request.nextUrl.search;
  const next = `${pathname}${search}`;
  if (next && next !== '/login' && !next.startsWith('/login?')) {
    loginUrl.searchParams.set('next', next);
  }
  return NextResponse.redirect(loginUrl);
}

export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const loggedIn = request.cookies.get('fa_logged_in')?.value === '1';

  if (isPublicAuthPath(pathname)) {
    if (loggedIn && (pathname.startsWith('/login') || pathname === '/setup' || pathname.startsWith('/setup/'))) {
      const next = request.nextUrl.searchParams.get('next');
      const dest = next && next.startsWith('/') && !next.startsWith('//') ? next : '/';
      return NextResponse.redirect(new URL(dest, request.url));
    }
    return NextResponse.next();
  }

  if (!loggedIn) {
    return loginRedirect(request);
  }

  return NextResponse.next();
}

export const config = {
  matcher: [
    '/((?!api|_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)',
  ],
};
