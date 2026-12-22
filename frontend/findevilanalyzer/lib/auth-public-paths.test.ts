import { describe, expect, it } from 'vitest';
import { isPublicAuthPath } from './auth-public-paths';

describe('isPublicAuthPath', () => {
  it('allows login and setup for signed-out users', () => {
    expect(isPublicAuthPath('/login')).toBe(true);
    expect(isPublicAuthPath('/login/')).toBe(true);
    expect(isPublicAuthPath('/setup')).toBe(true);
    expect(isPublicAuthPath('/setup/admin')).toBe(true);
  });

  it('allows signed-out SSO callback and no-access pages', () => {
    expect(isPublicAuthPath('/enterprise/sso/callback')).toBe(true);
    expect(isPublicAuthPath('/enterprise/sso/callback/')).toBe(true);
    expect(isPublicAuthPath('/enterprise/sso/no-access')).toBe(true);
    expect(isPublicAuthPath('/enterprise/sso/no-access/')).toBe(true);
  });

  it('does not weaken protection of other signed-in pages', () => {
    expect(isPublicAuthPath('/')).toBe(false);
    expect(isPublicAuthPath('/organizations')).toBe(false);
    expect(isPublicAuthPath('/organization/6')).toBe(false);
    expect(isPublicAuthPath('/settings')).toBe(false);
    expect(isPublicAuthPath('/enterprise/rbac')).toBe(false);
    expect(isPublicAuthPath('/enterprise/sso')).toBe(false);
    expect(isPublicAuthPath('/enterprise/sso/other')).toBe(false);
  });
});
