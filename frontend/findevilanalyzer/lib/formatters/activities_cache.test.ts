import { describe, expect, it } from 'vitest';

import { activitiesCacheSummary } from './activities_cache';

describe('activitiesCacheSummary', () => {
  it('summarizes app engagement', () => {
    expect(
      activitiesCacheSummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        process: { name: 'chrome.exe' },
        unmapped: { record_kind: 'app_engagement', on_host: true },
      })
    ).toBe('App engagement chrome.exe');
  });

  it('summarizes content opened', () => {
    expect(
      activitiesCacheSummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        file: { name: 'budget.xlsx', path: 'C:\\Users\\alice\\Documents\\budget.xlsx' },
        unmapped: { record_kind: 'content_opened', on_host: true },
      })
    ).toBe('Content opened budget.xlsx');
  });

  it('summarizes clipboard including synced', () => {
    expect(
      activitiesCacheSummary({
        '@timestamp': '2024-01-15T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        unmapped: {
          record_kind: 'clipboard',
          on_host: false,
          clipboard_text: 'contoso password paste',
        },
      })
    ).toBe('Clipboard (synced) contoso password paste');
  });
});
