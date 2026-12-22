import { describe, expect, it } from 'vitest';

import { mpEngineDbSummary } from './mpenginedb';

describe('mpEngineDbSummary', () => {
  it('summarizes a path tag with the file name', () => {
    expect(
      mpEngineDbSummary({
        '@timestamp': '2022-06-18T04:26:40.000Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        file: { name: 'contoso.exe', path: 'C:\\Users\\alice\\AppData\\Local\\Temp\\contoso.exe' },
        unmapped: { record_kind: 'path_tag', context: 'UnsignedPe' },
      })
    ).toBe('Path tag contoso.exe');
  });

  it('summarizes an ASR rule id', () => {
    expect(
      mpEngineDbSummary({
        '@timestamp': '2022-06-18T04:26:40.000Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        unmapped: {
          record_kind: 'asr_rule_state',
          asr_rule_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        },
      })
    ).toBe('ASR rule state aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee');
  });

  it('summarizes a file hash by volume and MFT entry', () => {
    expect(
      mpEngineDbSummary({
        '@timestamp': '2022-06-18T04:26:40.000Z',
        case_name: 'Acme',
        system_name: 'WS-01',
        unmapped: {
          record_kind: 'file_hashed',
          volume_serial: '1234-5678',
          mft_entry: '1001',
        },
      })
    ).toBe('File hash 1234-5678 1001');
  });
});
