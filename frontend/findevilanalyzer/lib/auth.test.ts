import { describe, expect, it } from 'vitest';
import { loginUrlWithReturn, safeReturnPath } from './auth';

describe('safeReturnPath', () => {
  it('allows in-app relative paths', () => {
    expect(
      safeReturnPath('/organization/6/search?doc_id=abc&index=evtx')
    ).toBe('/organization/6/search?doc_id=abc&index=evtx');
  });

  it('rejects open redirects and login loops', () => {
    expect(safeReturnPath('https://evil.test')).toBe('/');
    expect(safeReturnPath('//evil.test/path')).toBe('/');
    expect(safeReturnPath('/login')).toBe('/');
    expect(safeReturnPath(null)).toBe('/');
  });
});

describe('loginUrlWithReturn', () => {
  it('encodes next when a return path is provided', () => {
    expect(loginUrlWithReturn('/organization/6/search?doc_id=x')).toBe(
      '/login?next=%2Forganization%2F6%2Fsearch%3Fdoc_id%3Dx'
    );
  });

  it('returns bare login when destination is root', () => {
    expect(loginUrlWithReturn('/')).toBe('/login');
  });
});
