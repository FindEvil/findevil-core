import { describe, expect, it } from 'vitest';
import { iisSummary } from './iis';

describe('iisSummary', () => {
  it('formats access row with query, substatus, and user', () => {
    const line = iisSummary({
      '@timestamp': '2024-01-15T10:00:00.000Z',
      case_name: 'contoso',
      system_name: 'WS-01',
      http_request: {
        http_method: 'GET',
        url: { path: '/app.aspx', query_string: 'id=1' },
      },
      http_response: { code: 404 },
      src_endpoint: { ip: '192.0.2.10' },
      actor: { user: { name: 'contoso\\alice' } },
      unmapped: { iis: { sc_substatus: 11 } },
    });
    expect(line).toBe(
      'GET /app.aspx?id=1 → 404.11 from 192.0.2.10 (contoso\\alice)'
    );
  });

  it('omits query and user when absent', () => {
    const line = iisSummary({
      '@timestamp': '2024-01-15T10:00:00.000Z',
      case_name: 'contoso',
      system_name: 'WS-01',
      http_request: { http_method: 'POST', url: { path: '/api' } },
      http_response: { code: 200 },
      src_endpoint: { ip: '198.51.100.1' },
    });
    expect(line).toBe('POST /api → 200 from 198.51.100.1');
  });
});