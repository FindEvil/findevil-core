import { describe, expect, it } from 'vitest';

import {
  evtxEventSummary,
  hasActionDescription,
} from '@/lib/action-description';
import { eventSummary } from '@/lib/user-activity';

describe('action descriptions', () => {
  it('describes RDP logon with type, hosts, and account', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4624' },
        class_uid: 4005,
        system_name: 'HOST-B',
        user: { name: 'alice', domain: 'contoso' },
        src_endpoint: { hostname: 'HOST-A', ip: '10.1.2.38' },
        unmapped: { logon_type: 10, is_rdp: true },
      })
    ).toBe('Type 10 logon from HOST-A to HOST-B with contoso\\alice account');
  });

  it('uses TargetUserName for logon, not the computer Subject', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4624' },
        class_uid: 3002,
        logon_type_id: 2,
        system_name: 'WS-01',
        user: { name: 'alice' },
        unmapped: {
          evtx_event_data: {
            SubjectUserName: 'WS-01$',
            TargetUserName: 'alice',
          },
        },
      })
    ).toBe('Type 2 logon to WS-01 with alice account');
  });

  it('describes failed logon without a status reason', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4625' },
        class_uid: 3002,
        disposition_id: 2,
        system_name: 'WS-01',
        user: { name: 'alice' },
        src_endpoint: { ip: '10.1.2.38' },
        unmapped: { logon_type: 10, is_rdp: true },
      })
    ).toBe('Type 10 failed logon from 10.1.2.38 to WS-01 with alice account');
  });

  it('describes logoff and user-initiated logoff', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4634' },
        user: { name: 'alice' },
      })
    ).toBe('"alice" logged off');
    expect(
      evtxEventSummary({
        metadata: { event_code: '4647' },
        user: { name: 'alice' },
      })
    ).toBe('"alice" initiated logoff');
  });

  it('describes explicit credentials with the target account', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4648' },
        actor: { user: { name: 'admin' } },
        user: { name: 'svc' },
      })
    ).toBe('Explicit credentials with admin account as svc');
  });

  it('describes privilege assignment and group listing without lists', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4672' },
        actor: { user: { name: 'alice' } },
      })
    ).toBe('"alice" was assigned special privileges');
    expect(
      evtxEventSummary({
        metadata: { event_code: '4627' },
        user: { name: 'alice' },
      })
    ).toBe('"alice" had group membership listed');
  });

  it('describes scheduled task delete with the leaf name', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4699' },
        actor: { user: { name: 'alice' } },
        unmapped: {
          evtx_event_data: {
            SubjectUserName: 'alice',
            TaskName: '\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan',
          },
        },
      })
    ).toBe('"alice" deleted scheduled task "Schedule Scan"');
  });

  it('degrades scheduled task copy when the name is missing', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4698' },
        actor: { user: { name: 'alice' } },
        unmapped: { evtx_event_data: { SubjectUserName: 'alice' } },
      })
    ).toBe('"alice" created a scheduled task');
  });

  it('uses Unknown user when the doer is missing', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4700' },
        unmapped: {
          evtx_event_data: { TaskName: '\\Nightly backup' },
        },
      })
    ).toBe('Unknown user enabled scheduled task "Nightly backup"');
  });

  it('does not use a raw Windows message for catalogued or unknown IDs', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4699' },
        message: 'A scheduled task was deleted.',
        actor: { user: { name: 'alice' } },
        unmapped: {
          evtx_event_data: { SubjectUserName: 'alice', TaskName: '\\Foo' },
        },
      })
    ).toBe('"alice" deleted scheduled task "Foo"');
    expect(
      evtxEventSummary({
        metadata: { event_code: '4688' },
        message: 'A new process has been created.',
        unmapped: { channel: 'Security' },
      })
    ).toBe('Event 4688 | Security');
  });

  it('prefixes EID on surfaces without an Event ID column', () => {
    const hit = {
      type: 'evtx',
      metadata: { event_code: '4699' },
      actor: { user: { name: 'alice' } },
      unmapped: {
        evtx_event_data: { SubjectUserName: 'alice', TaskName: '\\Foo' },
      },
    };
    expect(evtxEventSummary(hit)).toBe('"alice" deleted scheduled task "Foo"');
    expect(evtxEventSummary(hit, { includeEventId: true })).toBe(
      'EID 4699 | "alice" deleted scheduled task "Foo"'
    );
    expect(eventSummary(hit)).toBe('EID 4699 | "alice" deleted scheduled task "Foo"');
  });

  it('does not treat uncatalogued IDs as Action descriptions', () => {
    expect(
      hasActionDescription({
        metadata: { event_code: '4688' },
        unmapped: { channel: 'Security' },
      })
    ).toBe(false);
  });

  it('describes a System 7045 service install', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '7045' },
        actor: { user: { name: 'localsystem' } },
        win_service: { name: 'RemoteTools', cmd_line: 'C:\\temp\\agent.exe' },
        unmapped: {
          evtx_event_data: {
            ServiceName: 'RemoteTools',
            ImagePath: 'C:\\temp\\agent.exe',
          },
        },
      })
    ).toBe('"localsystem" installed service "RemoteTools" (C:\\temp\\agent.exe)');
  });

  it('describes a Security 4697 service install', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '4697' },
        actor: { user: { name: 'alice', domain: 'contoso' } },
        unmapped: {
          evtx_event_data: {
            SubjectUserName: 'alice',
            SubjectDomainName: 'CONTOSO',
            ServiceName: 'RemoteTools',
            ServiceFileName: 'C:\\temp\\agent.exe',
          },
        },
      })
    ).toBe('"alice" installed service "RemoteTools" (C:\\temp\\agent.exe)');
  });

  it('describes inbound RDP 1149 like a 4624 RDP logon', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '1149' },
        system_name: 'WS-01',
        unmapped: {
          event_id: 1149,
          channel: 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
          evtx_event_data: {
            UserData: { EventXML: { Param1: 'alice', Param2: 'contoso', Param3: '10.1.2.38' } },
          },
        },
        src_endpoint: { ip: '10.1.2.38' },
        actor: { user: { name: 'alice' } },
      })
    ).toBe('Type 10 logon from 10.1.2.38 to WS-01 with contoso\\alice account');
  });

  it('includes available 10028 EventData parameters', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '10028' },
        unmapped: {
          event_id: 10028,
          channel: 'System',
          evtx_event_data: {
            param1: '10.1.2.34',
            param2: '591c',
            param3: 'C:\\Users\\alice\\Desktop\\scan.exe',
            param4: '{00000000-1111-2222-3333-444444444444}',
          },
        },
      })
    ).toBe(
      'DCOM denied local activation of "scan.exe" (C:\\Users\\alice\\Desktop\\scan.exe) from 10.1.2.34 (CLSID {00000000-1111-2222-3333-444444444444}; 591c)'
    );
  });

  it('uses named 10028 application and CLSID fields', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '10028' },
        unmapped: {
          event_id: 10028,
          channel: 'System',
          evtx_event_data: {
            ApplicationName: 'RemoteTools',
            CLSID: '{00000000-1111-2222-3333-444444444444}',
            APPID: '{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}',
          },
        },
      })
    ).toBe(
      'DCOM denied local activation of "RemoteTools" (CLSID {00000000-1111-2222-3333-444444444444}; APPID {aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee})'
    );
  });

  it('describes Application connect/disconnect from the data blob', () => {
    expect(
      evtxEventSummary({
        metadata: { event_code: '101' },
        unmapped: {
          channel: 'Application',
          evtx_event_data: {
            _data_raw: [
              'alice Disconnected',
              'Executable Path: C:\\Program Files\\RemoteTools\\ClientService.exe',
            ],
          },
        },
      })
    ).toBe('"alice" disconnected (ClientService.exe)');
  });
});
