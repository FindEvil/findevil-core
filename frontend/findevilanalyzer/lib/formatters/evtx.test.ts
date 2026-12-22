import { describe, expect, it } from 'vitest';

import { evtxFormatter } from './evtx';

describe('evtxFormatter Action descriptions', () => {
  it('uses the shared sentence with an EID prefix for wave-1 events', () => {
    expect(
      evtxFormatter.formatSummary?.(
        {
          '@timestamp': '2024-06-01T12:00:00Z',
          case_name: 'Acme',
          system_name: 'WS-01',
          metadata: { event_code: '4699' },
          actor: { user: { name: 'alice' } },
          unmapped: {
            event_id: 4699,
            channel: 'Security',
            evtx_event_data: {
              SubjectUserName: 'alice',
              TaskName: '\\Nightly backup',
            },
          },
        }
      )
    ).toBe('EID 4699 | "alice" deleted scheduled task "Nightly backup"');
  });

  it('leaves uncatalogued search rows to the existing formatters', () => {
    expect(
      evtxFormatter.formatSummary?.({
        '@timestamp': '2024-06-01T12:00:00Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        metadata: { event_code: '1116' },
        unmapped: { event_id: 1116, channel: 'Microsoft-Windows-Windows Defender/Operational' },
      })
    ).toBe('');
  });
});
