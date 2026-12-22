import { describe, expect, it } from 'vitest';

import { browserActivitySummary } from './browser_activity';

describe('browserActivitySummary', () => {
  it('summarizes a Visit', () => {
    expect(
      browserActivitySummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        http_request: { url: { url: 'https://intranet.contoso.com/owa' } },
        unmapped: {
          record_kind: 'visit',
          browser_product: 'chrome',
          visit_type: 'typed',
        },
      })
    ).toBe('chrome: Visit https://intranet.contoso.com/owa (typed)');
  });

  it('summarizes a Download', () => {
    expect(
      browserActivitySummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        file: { name: 'report.pdf', path: 'C:\\Users\\alice\\Downloads\\report.pdf' },
        unmapped: {
          record_kind: 'download',
          browser_product: 'edge',
          download_state: 'complete',
        },
      })
    ).toBe('edge: Download report.pdf (complete)');
  });

  it('summarizes a Typed search', () => {
    expect(
      browserActivitySummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        unmapped: {
          record_kind: 'typed_search',
          browser_product: 'firefox',
          query: 'contoso vpn',
        },
      })
    ).toBe('firefox: Search contoso vpn');
  });

  it('summarizes a Cookie', () => {
    expect(
      browserActivitySummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        unmapped: {
          record_kind: 'cookie',
          browser_product: 'chrome',
          cookie_host: 'intranet.contoso.com',
          cookie_name: 'SID',
        },
      })
    ).toBe('chrome: Cookie SID @ intranet.contoso.com');
  });

  it('summarizes a Saved login', () => {
    expect(
      browserActivitySummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        http_request: { url: { url: 'https://intranet.contoso.com/owa' } },
        unmapped: {
          record_kind: 'saved_login',
          browser_product: 'chrome',
          username: 'alice',
        },
      })
    ).toBe('chrome: Saved login alice @ https://intranet.contoso.com/owa');
  });

  it('summarizes a Session tab', () => {
    expect(
      browserActivitySummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        http_request: { url: { url: 'https://intranet.contoso.com/owa' } },
        unmapped: {
          record_kind: 'session_tab',
          browser_product: 'chrome',
        },
      })
    ).toBe('chrome: Session tab https://intranet.contoso.com/owa');
  });

  it('summarizes Media playback', () => {
    expect(
      browserActivitySummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        http_request: { url: { url: 'https://video.contoso.com/watch?v=1' } },
        unmapped: {
          record_kind: 'media_playback',
          browser_product: 'edge',
        },
      })
    ).toBe('edge: Media https://video.contoso.com/watch?v=1');
  });
});
