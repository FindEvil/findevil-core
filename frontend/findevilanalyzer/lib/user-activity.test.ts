import { describe, expect, it } from 'vitest';

import {
  evtxEventSummary,
  eventSummary,
  summarize4798,
  summarize5379,
  summarizeLogCleared,
  windowsAuditOutcome,
} from '@/lib/user-activity';

describe('summarizeLogCleared', () => {
  it('1102 with username only (no domain)', () => {
    expect(
      summarizeLogCleared({
        metadata: { event_code: '1102' },
        actor: { user: { name: 'administrator', domain: 'ws-01' } },
        unmapped: { cleared_log_channel: 'Security' },
      })
    ).toBe('"administrator" cleared the Security Event Log');
  });

  it('104 PowerShell channel', () => {
    expect(
      summarizeLogCleared({
        metadata: { event_code: '104' },
        actor: { user: { name: 'alice' } },
        unmapped: {
          cleared_log_channel: 'Microsoft-Windows-PowerShell/Operational',
        },
      })
    ).toBe('"alice" cleared the PowerShell Event Log');
  });

  it('104 Application channel', () => {
    expect(
      summarizeLogCleared({
        metadata: { event_code: '104' },
        actor: { user: { name: 'bob' } },
        unmapped: { cleared_log_channel: 'Application' },
      })
    ).toBe('"bob" cleared the Application Event Log');
  });

  it('1102 without username uses Unknown user', () => {
    expect(
      summarizeLogCleared({
        metadata: { event_code: '1102' },
        unmapped: { cleared_log_channel: 'Security' },
      })
    ).toBe('Unknown user cleared the Security Event Log');
  });
});

describe('windowsAuditOutcome', () => {
  it('maps Security Keywords Audit Success / Failure', () => {
    expect(windowsAuditOutcome('0x8020000000000000')).toBe('success');
    expect(windowsAuditOutcome('0x8010000000000000')).toBe('failure');
    expect(windowsAuditOutcome(null)).toBeNull();
  });
});

describe('summarize5379', () => {
  it('username only successfully read', () => {
    expect(
      summarize5379({
        metadata: { event_code: '5379' },
        actor: { user: { name: 'alice', domain: 'CONTOSO' } },
        unmapped: {
          count_of_credentials_returned: 1,
          return_code: 0,
          credential_target: 'WindowsLive:target=virtualapp/didlogical',
        },
      })
    ).toBe(
      '"alice" successfully read 1 credential from Credential Manager (virtualapp/didlogical)'
    );
  });

  it('username only failed read', () => {
    expect(
      summarize5379({
        metadata: { event_code: '5379' },
        actor: { user: { name: 'alice', domain: 'CONTOSO' } },
        unmapped: {
          count_of_credentials_returned: 0,
          return_code: 3221226021,
          credential_target:
            'WindowsLive:(token):name=02ndjkcibsdylqch;service=foo',
        },
      })
    ).toBe(
      '"alice" failed to read 0 credentials from Credential Manager (token 02ndjkcibsdylqch)'
    );
  });
});

describe('summarize4798 / evtxEventSummary', () => {
  it('Subject enumerated Target local groups without domains', () => {
    const hit = {
      type: 'evtx',
      metadata: { event_code: '4798' },
      actor: { user: { name: 'RandyFranklinSmith', domain: 'AzureAD' } },
      user: { name: 'Administrator', domain: 'WS-01' },
      process: { name: 'mmc.exe' },
      unmapped: {
        evtx_event_data: {
          SubjectUserName: 'RandyFranklinSmith',
          SubjectDomainName: 'AzureAD',
          TargetUserName: 'Administrator',
          TargetDomainName: 'WS-01',
          CallerProcessName: 'C:\\Windows\\System32\\mmc.exe',
        },
      },
    };
    expect(summarize4798(hit)).toBe(
      '"RandyFranklinSmith" enumerated "Administrator"\'s local groups (mmc.exe)'
    );
    expect(evtxEventSummary(hit)).toBe(
      '"RandyFranklinSmith" enumerated "Administrator"\'s local groups (mmc.exe)'
    );
  });

  it('self-enum uses their own wording', () => {
    expect(
      summarize4798({
        metadata: { event_code: '4798' },
        actor: { user: { name: 'alice', domain: 'CONTOSO' } },
        user: { name: 'alice', domain: 'CONTOSO' },
        process: { name: 'whoami.exe' },
        unmapped: {},
      })
    ).toBe('"alice" enumerated their own local groups (whoami.exe)');
  });

  it('routes 5379 through curated summary', () => {
    const text = evtxEventSummary({
      type: 'evtx',
      metadata: { event_code: '5379' },
      message: 'generic should not win',
      actor: { user: { name: 'alice', domain: 'CONTOSO' } },
      unmapped: {
        count_of_credentials_returned: 2,
        return_code: 0,
        credential_target: 'LegacyGeneric:target=MicrosoftAccount:user=alice@contoso.com',
      },
    });
    expect(text).toBe(
      '"alice" successfully read 2 credentials from Credential Manager (alice@contoso.com)'
    );
  });
});

describe('eventSummary', () => {
  it('summarizes Activities cache clipboard rows', () => {
    expect(
      eventSummary({
        type: 'activities_cache',
        unmapped: {
          record_kind: 'clipboard',
          on_host: false,
          clipboard_text: 'contoso password paste',
        },
      })
    ).toBe('Clipboard (synced) contoso password paste');
  });

  it('describes ShellBags as explored folders with the user when known', () => {
    expect(
      eventSummary({
        type: 'shellbags',
        user: { name: 'alice' },
        file: { name: 'ProgramData' },
      })
    ).toBe('"alice" explored folder "ProgramData"');
    expect(
      eventSummary({
        type: 'shellbags',
        file: { name: 'c$' },
      })
    ).toBe('explored folder "c$"');
  });
});
