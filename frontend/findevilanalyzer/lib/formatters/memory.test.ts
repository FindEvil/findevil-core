import { describe, expect, it } from 'vitest';
import { memorySummary } from './memory';

describe('memorySummary', () => {
  it('summarizes process rows with pid and name', () => {
    expect(
      memorySummary({
        '@timestamp': '2005-06-25T16:00:00.000Z',
        case_name: 'contoso',
        system_name: 'WS-01',
        kind: 'process',
        process: {
          name: 'lsass.exe',
          pid: 628,
          command_line: 'C:\\WINDOWS\\system32\\lsass.exe',
        },
        unmapped: { kind: 'process' },
      })
    ).toBe('Process lsass.exe (pid 628)');
  });

  it('summarizes network rows with endpoints and state', () => {
    expect(
      memorySummary({
        '@timestamp': '2005-06-25T16:00:20.000Z',
        case_name: 'contoso',
        system_name: 'WS-01',
        kind: 'network',
        process: { pid: 1180 },
        src_endpoint: { ip: '192.168.0.10', port: 139 },
        dst_endpoint: { ip: '192.168.0.55', port: 445 },
        connection_info: { protocol_name: 'tcp' },
        unmapped: { kind: 'network', state: 'ESTABLISHED' },
      })
    ).toBe('Network tcp 192.168.0.10:139 → 192.168.0.55:445 ESTABLISHED pid 1180');
  });

  it('summarizes module rows with path and base', () => {
    expect(
      memorySummary({
        '@timestamp': '2005-06-25T16:00:00.000Z',
        case_name: 'contoso',
        system_name: 'WS-01',
        kind: 'module',
        process: { pid: 628 },
        module: {
          name: 'ntdll.dll',
          base_address: '0x7c900000',
          file: { path: 'C:\\WINDOWS\\system32\\ntdll.dll', size: 708608 },
        },
        unmapped: { kind: 'module' },
      })
    ).toBe('Module C:\\WINDOWS\\system32\\ntdll.dll @ 0x7c900000 (pid 628)');
  });

  it('summarizes suspicious-sign rows with type, title, and pid', () => {
    expect(
      memorySummary({
        '@timestamp': '2005-06-25T16:00:00.000Z',
        case_name: 'contoso',
        system_name: 'WS-01',
        kind: 'suspicious',
        process: { pid: 2188, name: 'spoolsv.exe' },
        finding_info: {
          title: 'Injected PE in process memory',
          analytic: { name: 'PE_INJECT' },
        },
        unmapped: {
          kind: 'suspicious',
          sign_type: 'PE_INJECT',
          virtual_address: '0x1840000',
        },
      })
    ).toBe(
      'Suspicious PE_INJECT: Injected PE in process memory @ 0x1840000 (pid 2188)'
    );
  });
});
