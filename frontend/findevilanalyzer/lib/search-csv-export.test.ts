import { describe, expect, it } from 'vitest';

import { recordCommentPresenceKey } from '@/lib/record-comment-keys';
import {
  SEARCH_CSV_HEADERS,
  attributedUsername,
  buildSearchCsv,
  csvCell,
  csvDateTimeCell,
  formatCsvUtcDateTime,
  formatEvidenceSource,
  formatStatusTag,
  searchActivityDescription,
  searchCsvFilename,
  searchCsvRow,
} from '@/lib/search-csv-export';

describe('search CSV headers', () => {
  it('uses the analyst export column names in order', () => {
    expect([...SEARCH_CSV_HEADERS]).toEqual([
      'Status/Tag',
      'System Name',
      'Date/Time (UTC)',
      'Evidence Source',
      'Activity Description',
      'Details/Comments',
      'User',
    ]);
  });
});

describe('formatStatusTag', () => {
  it('spells m/s/g and title-cases other tags', () => {
    expect(formatStatusTag(['m', 's'])).toBe('Malicious, Suspicious');
    expect(formatStatusTag(['g'])).toBe('Good');
    expect(formatStatusTag(['registry_ntuser'])).toBe('Registry Ntuser');
    expect(formatStatusTag(undefined)).toBe('');
    expect(formatStatusTag([])).toBe('');
  });
});

describe('formatCsvUtcDateTime', () => {
  it('uses space-separated UTC without T, milliseconds, or Z', () => {
    expect(
      formatCsvUtcDateTime({ '@timestamp': '2026-09-14T18:04:05.123Z' })
    ).toBe('2026-09-14 18:04:05');
    expect(
      formatCsvUtcDateTime({ '@timestamp': '2026-09-14T18:04:05Z' })
    ).toBe('2026-09-14 18:04:05');
  });

  it('marks unknown execution time', () => {
    expect(
      formatCsvUtcDateTime({
        '@timestamp': '2026-09-14T18:04:05Z',
        unmapped: { execution_time_unknown: true },
      })
    ).toBe('Unknown');
  });
});

describe('formatEvidenceSource', () => {
  it('uses artifact display names, not raw index ids', () => {
    expect(formatEvidenceSource('evtx')).toBe('EVTX');
    expect(formatEvidenceSource('evtx-v2')).toBe('EVTX');
    expect(formatEvidenceSource('prefetch')).toBe('Prefetch');
    expect(formatEvidenceSource('shimcache')).toBe('ShimCache');
    expect(formatEvidenceSource('registry')).toBe('Registry');
  });

  it('adds the Windows log and EID for EVTX rows', () => {
    expect(
      formatEvidenceSource('evtx', {
        metadata: { event_code: '4624', log_name: 'Security' },
        unmapped: { channel: 'Security' },
      })
    ).toBe('Security EID 4624');
    expect(
      formatEvidenceSource('evtx', {
        metadata: { event_code: '1149' },
        unmapped: {
          channel:
            'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
        },
      })
    ).toBe('RCM/Operational EID 1149');
  });
});

describe('searchActivityDescription', () => {
  it('uses the timeline logon sentence without duplicating EID', () => {
    expect(
      searchActivityDescription('evtx', {
        metadata: { event_code: '4624', log_name: 'Security' },
        class_uid: 3002,
        logon_type_id: 2,
        system_name: 'WS-01',
        user: { name: 'alice', domain: 'contoso' },
        unmapped: { channel: 'Security' },
      })
    ).toBe('Type 2 logon to WS-01 with contoso\\alice account');
  });

  it('pipes Logon ID onto the activity description when present', () => {
    expect(
      searchActivityDescription('evtx', {
        metadata: { event_code: '4624', log_name: 'Security' },
        class_uid: 3002,
        logon_type_id: 2,
        system_name: 'WS-01',
        user: { name: 'alice' },
        unmapped: { channel: 'Security', logon_id: '0x1a2b3c' },
      })
    ).toBe('Type 2 logon to WS-01 with alice account | Logon ID: 0x1a2b3c');
  });

  it('pipes Session ID when there is a session uid but no LogonId', () => {
    expect(
      searchActivityDescription('prefetch', {
        process: { name: 'notepad.exe' },
        session_id: 'sess-99',
      })
    ).toBe('Execution of "notepad.exe" | Session ID: sess-99');
  });

  it('describes prefetch as an execution', () => {
    expect(
      searchActivityDescription('prefetch', {
        process: { name: 'notepad.exe' },
      })
    ).toBe('Execution of "notepad.exe"');
  });

  it('describes a registry service ImagePath without an em dash', () => {
    expect(
      searchActivityDescription('registry', {
        value_name: 'ImagePath',
        key_path: 'ControlSet001\\Services\\RemoteTools',
      })
    ).toBe('Service ImagePath set for "RemoteTools"');
  });

  it('prefixes MFT paths with created/modified/accessed', () => {
    expect(
      searchActivityDescription('mft', {
        activity_id: 1,
        file: { path: 'C:/Users/alice/Desktop/scan.exe' },
      })
    ).toBe('Created C:/Users/alice/Desktop/scan.exe');
  });

  it('names the ShellBags folder with the exploring user', () => {
    expect(
      searchActivityDescription('shellbags', {
        file: { name: 'Desktop', path: 'C:/Users/alice/Desktop' },
      })
    ).toBe('"alice" explored folder "Desktop"');
    expect(
      searchActivityDescription('shellbags', {
        user: { name: 'alice' },
        file: { name: 'c$' },
      })
    ).toBe('"alice" explored folder "c$"');
    expect(
      searchActivityDescription('shellbags', {
        file: { name: 'ProgramData' },
      })
    ).toBe('explored folder "ProgramData"');
  });

  it('uses the Windows message for Application rows without a data blob', () => {
    expect(
      searchActivityDescription('evtx', {
        metadata: { event_code: '100' },
        message: 'Faulting application name: notepad.exe, version: 10.0',
        unmapped: { channel: 'Application' },
      })
    ).toBe('Faulting application name: notepad.exe, version: 10.0');
  });

  it('describes Application connect/disconnect from the data blob', () => {
    expect(
      searchActivityDescription('evtx', {
        metadata: { event_code: '100' },
        unmapped: {
          channel: 'Application',
          evtx_event_data: {
            _data_blob:
              'alice Connected\nExecutable Path: C:\\Program Files\\RemoteTools\\ClientService.exe',
          },
        },
      })
    ).toBe('"alice" connected (ClientService.exe)');
  });

  it('uses the 7045 service-install sentence', () => {
    expect(
      searchActivityDescription('evtx', {
        metadata: { event_code: '7045' },
        actor: { user: { name: 'localsystem' } },
        win_service: { name: 'RemoteTools', cmd_line: 'C:\\temp\\agent.exe' },
        unmapped: {
          evtx_event_data: {
            ServiceName: 'RemoteTools',
            ImagePath: 'C:\\temp\\agent.exe',
            AccountName: 'LocalSystem',
          },
        },
      })
    ).toBe(
      '"localsystem" installed service "RemoteTools" (C:\\temp\\agent.exe)'
    );
  });
});

describe('attributedUsername', () => {
  it('includes domain\\username when a domain is present', () => {
    expect(attributedUsername({ user: { name: 'contoso\\alice' } })).toBe(
      'contoso\\alice'
    );
    expect(
      attributedUsername({
        user: { name: 'alice', domain: 'contoso' },
      })
    ).toBe('contoso\\alice');
    expect(attributedUsername({ actor: { user: { name: 'alice' } } })).toBe(
      'alice'
    );
    expect(attributedUsername({})).toBe('');
  });

  it('prefers the EVTX target user over the subject', () => {
    expect(
      attributedUsername({
        unmapped: {
          evtx_event_data: {
            SubjectUserName: 'WS-01$',
            TargetUserName: 'alice',
          },
        },
      })
    ).toBe('alice');
  });
});

describe('buildSearchCsv', () => {
  it('maps a tagged EVTX row onto the export columns', () => {
    const commentKey = recordCommentPresenceKey('evtx', 'doc-1');
    const csv = buildSearchCsv(
      [
        {
          _id: 'doc-1',
          _index: 'evtx',
          _source: {
            '@timestamp': '2026-09-14T18:04:05.999Z',
            system_name: 'WS-01',
            tags: ['m'],
            metadata: { event_code: '4624', log_name: 'Security' },
            class_uid: 3002,
            logon_type_id: 2,
            user: { name: 'alice', domain: 'contoso' },
            unmapped: { channel: 'Security' },
          },
        },
      ],
      { [commentKey]: 'Looks like a real logon' }
    );

    expect(csv.startsWith('\uFEFF')).toBe(true);

    const [header, row] = csv.replace(/^\uFEFF/, '').trimEnd().split('\n');
    expect(header).toBe(SEARCH_CSV_HEADERS.join(','));
    expect(row).toBe(
      [
        'Malicious',
        'WS-01',
        csvDateTimeCell('2026-09-14 18:04:05'),
        'Security EID 4624',
        csvCell('Type 2 logon to WS-01 with contoso\\alice account'),
        csvCell('Looks like a real logon'),
        'contoso\\alice',
      ].join(',')
    );
  });

  it('leaves tag, comments, and user blank when nothing is attributed', () => {
    const cells = searchCsvRow({
      _id: 'doc-2',
      _index: 'prefetch',
      _source: {
        '@timestamp': '2026-09-14T01:02:03Z',
        system_name: 'WS-01',
        process: { name: 'chrome.exe' },
      },
    });
    expect(cells).toEqual([
      '',
      'WS-01',
      '2026-09-14 01:02:03',
      'Prefetch',
      'Execution of "chrome.exe"',
      '',
      '',
    ]);
  });

  it('quotes cells that contain commas', () => {
    expect(csvCell('a, b')).toBe('"a, b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
  });
});

describe('searchCsvFilename', () => {
  it('uses an underscore instead of a space in the timestamp', () => {
    expect(searchCsvFilename(new Date('2026-09-14T18:04:05.000Z'))).toBe(
      'search_results_2026-09-14_18:04:05.csv'
    );
  });
});
