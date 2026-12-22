import { describe, expect, it } from 'vitest';

import {
  formatEvtxEventDataForDisplay,
  getEvtxChannel,
  getEvtxEventBlock,
  getEvtxEventDataObject,
  getEvtxEventId,
  getEvtxLogonTypeId,
  getRdpClientServerTarget,
  isRdpClientOutboundEvent,
  isRdpInbound1149,
  mergeEvtxEventIntoSource,
  parsePowerShellHostApplication,
  summarizeRdpClientEvtx,
  summarizeRdpInbound1149,
  unescapeEvtxDisplayText,
} from './evtx-normalize';

describe('evtx-normalize', () => {
  const ocsfHit = {
    class_uid: 3002,
    metadata: {
      event_code: '4624',
      log_name: 'Security',
      mapping_version: '2.0',
    },
    unmapped: {
      event_id: 4624,
      channel: 'Security',
      logon_type: 3,
      time_status: 'ok',
    },
    logon_type_id: 3,
    actor: { user: { name: 'example\\jdoe' } },
    evtx_raw: {
      Event: {
        System: { EventID: 4624, Channel: 'Security' },
        EventData: { TargetUserName: 'jdoe' },
      },
    },
  };

  it('reads event id from metadata.event_code', () => {
    expect(getEvtxEventId(ocsfHit)).toBe(4624);
  });

  it('reads channel from metadata.log_name', () => {
    expect(getEvtxChannel(ocsfHit)).toBe('Security');
  });

  it('reads logon type from canonical logon_type_id', () => {
    expect(getEvtxLogonTypeId(ocsfHit)).toBe(3);
  });

  it('falls back to unmapped.logon_type for logon type', () => {
    const { logon_type_id, ...withoutCanonical } = ocsfHit;
    void logon_type_id;
    expect(getEvtxLogonTypeId(withoutCanonical)).toBe(3);
  });

  it('extracts raw event block from evtx_raw', () => {
    const block = getEvtxEventBlock(ocsfHit);
    expect(block?.EventData).toEqual({ TargetUserName: 'jdoe' });
  });

  it('mergeEvtxEventIntoSource promotes nested Event for legacy formatters', () => {
    const merged = mergeEvtxEventIntoSource(ocsfHit);
    expect(merged.Event).toBeDefined();
    expect((merged.Event as { EventData?: { TargetUserName?: string } }).EventData?.TargetUserName).toBe(
      'jdoe'
    );
  });

  const tier1OcsfHit = {
    class_uid: 3002,
    metadata: { event_code: '4625', log_name: 'Security' },
    unmapped: {
      event_id: 4625,
      channel: 'Security',
      time_status: 'ok',
      evtx_system: { channel: 'Security', event_id: 4625, computer: 'HOST01' },
      evtx_event_data: {
        TargetUserName: 'jdoe',
        TargetDomainName: 'EXAMPLE',
        LogonType: 3,
      },
    },
  };

  it('reads EventData from unmapped.evtx_event_data when evtx_raw absent', () => {
    expect(getEvtxEventDataObject(tier1OcsfHit)).toEqual({
      TargetUserName: 'jdoe',
      TargetDomainName: 'EXAMPLE',
      LogonType: 3,
    });
  });

  it('reconstructs event block from unmapped tier1 fields', () => {
    const block = getEvtxEventBlock(tier1OcsfHit);
    expect(block?.EventData).toEqual({
      TargetUserName: 'jdoe',
      TargetDomainName: 'EXAMPLE',
      LogonType: 3,
    });
    const merged = mergeEvtxEventIntoSource(tier1OcsfHit);
    expect(merged.Event).toBeDefined();
  });

  const rdpClient1024 = {
    class_uid: 4005,
    message: 'RDP client connecting from WS-01 to 10.0.0.22',
    metadata: {
      event_code: '1024',
      log_name: 'Microsoft-Windows-TerminalServices-RDPClient/Operational',
    },
    device: { name: 'WS-01.contoso.com', hostname: 'WS-01' },
    src_endpoint: { name: 'WS-01.contoso.com', hostname: 'WS-01' },
    dst_endpoint: { ip: '10.0.0.22', name: '10.0.0.22' },
    unmapped: {
      event_id: 1024,
      channel: 'Microsoft-Windows-TerminalServices-RDPClient/Operational',
      rdp_role: 'client',
      rdp_server: '10.0.0.22',
      is_rdp: true,
      evtx_event_data: {
        Name: 'Server Name',
        Value: '10.0.0.22',
        CustomLevel: 'Info',
      },
    },
  };

  it('detects outbound RDPClient 1024', () => {
    expect(isRdpClientOutboundEvent(rdpClient1024)).toBe(true);
    expect(getRdpClientServerTarget(rdpClient1024)).toBe('10.0.0.22');
    expect(summarizeRdpClientEvtx(rdpClient1024)).toBe(
      'RDP client connecting from WS-01 to 10.0.0.22'
    );
  });

  it('builds RDPClient summary from endpoints when message missing', () => {
    const { message: _m, ...withoutMsg } = rdpClient1024;
    void _m;
    expect(summarizeRdpClientEvtx(withoutMsg)).toBe(
      'Outbound RDP connecting from WS-01 to 10.0.0.22'
    );
  });

  const rdp1149 = {
    class_uid: 4005,
    message: 'RDP logon from 10.0.0.5 to HOST01 as example\\jdoe',
    metadata: {
      event_code: '1149',
      log_name: 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
    },
    device: { name: 'HOST01.example.local', hostname: 'HOST01' },
    src_endpoint: { ip: '10.0.0.5' },
    dst_endpoint: { name: 'HOST01.example.local', hostname: 'HOST01' },
    actor: { user: { name: 'jdoe', domain: 'example' } },
    unmapped: {
      event_id: 1149,
      channel: 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
      rdp_role: 'server',
      is_rdp: true,
    },
  };

  it('summarizes inbound RDP 1149 from→to with user', () => {
    expect(isRdpInbound1149(rdp1149)).toBe(true);
    expect(summarizeRdpInbound1149(rdp1149)).toBe(
      'RDP logon from 10.0.0.5 to HOST01 as example\\jdoe'
    );
  });

  it('renders PowerShell _data_blob with real line breaks (not JSON escapes)', () => {
    const blob =
      'NewEngineState=Available\r\n\tPreviousEngineState=None\r\n\tHostApplication=powershell.exe -NoProfile';
    const text = formatEvtxEventDataForDisplay({
      _data_raw: ['Available', 'None', blob],
      _data_blob: blob,
    });
    expect(text).toBeTruthy();
    expect(text).not.toContain('\\r\\n');
    expect(text).not.toContain('\\t');
    expect(text).toContain('NewEngineState=Available');
    expect(text).toContain('\n\tPreviousEngineState=None');
    expect(parsePowerShellHostApplication({ _data_blob: blob })).toBe(
      'powershell.exe -NoProfile'
    );
  });

  it('unescapes literal \\r\\n\\t sequences from stringified blobs', () => {
    const literal =
      'NewEngineState=Available\\r\\n\\tPreviousEngineState=None\\r\\n\\tHostApplication=powershell.exe';
    expect(unescapeEvtxDisplayText(literal)).toContain('\n\tPreviousEngineState=None');
    expect(unescapeEvtxDisplayText(literal)).not.toContain('\\r\\n');
    // Do not turn path `\temp` into a tab.
    expect(unescapeEvtxDisplayText('C:\\temp\\file.ps1')).toBe('C:\\temp\\file.ps1');
  });

  it('formats _data_raw arrays without JSON.stringify escapes', () => {
    const text = formatEvtxEventDataForDisplay({
      _data_raw: [
        'Available',
        'None',
        'NewEngineState=Available\r\n\tPreviousEngineState=None',
      ],
    });
    expect(text).toContain('Available');
    expect(text).toContain('\n\tPreviousEngineState=None');
    expect(text).not.toMatch(/\\r\\n/);
  });
});
