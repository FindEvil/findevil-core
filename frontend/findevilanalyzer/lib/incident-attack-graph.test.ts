import { describe, expect, it } from 'vitest';
import type { SearchResult } from '@/components/SearchResults';
import {
  buildAttackGraph,
  buildAttackGraphSvg,
  buildExecutiveBriefHtml,
  isPrivateIpv4,
  normalizeHostToken,
} from '@/lib/incident-attack-graph';

function makeHit(
  id: string,
  index: string,
  ts: string,
  host: string,
  extra: Record<string, unknown> = {},
  tags: string[] = ['m']
): SearchResult {
  return {
    _id: id,
    _index: index,
    _source: {
      '@timestamp': ts,
      case_name: 'beta-ir',
      system_name: host,
      tags,
      ...extra,
    },
  };
}

describe('incident-attack-graph', () => {
  it('normalizes KAPE prefixes, DNS suffixes, and RFC1918 checks', () => {
    expect(normalizeHostToken('20260909154554-LELCO1D-MAORTI1')).toBe('LELCO1D-MAORTI1');
    expect(normalizeHostToken('LA-LLCP-DC01.llcp.com')).toBe('LA-LLCP-DC01');
    expect(isPrivateIpv4('10.1.1.238')).toBe(true);
    expect(isPrivateIpv4('192.168.1.5')).toBe(true);
    expect(isPrivateIpv4('203.0.113.42')).toBe(false);
  });

  it('unifies IP and hostname from 4624/1149 and extracts full Beta IR-like attack path', () => {
    const events: SearchResult[] = [
      // Sentinel placeholder should not pollute replaySteps
      makeHit('u1', 'registry', '1700-01-01T00:00:00', '20260909154554-LELCO1D-MAORTI1'),
      // MFT netscan staging
      makeHit(
        'm1',
        'mft',
        '2026-05-30T08:21:20Z',
        '20260909154554-LELCO1D-MAORTI1',
        { file: { path: 'C:/Users/administrator/Desktop/netscan.exe' } },
        ['s']
      ),
      // 4624 pairs 10.1.1.238 <-> LA-LLCP-FS
      makeHit('e1', 'evtx-v2', '2026-08-27T09:18:27Z', '20260909154554-LELCO1D-MAORTI1', {
        src_endpoint: { ip: '10.1.1.238', hostname: 'LA-LLCP-FS' },
        actor: { user: { name: 'administrator', domain: 'llcp' } },
        unmapped: { event_id: 4624, logon_type: 3 },
      }),
      // 30833 SMBClient probe to DC01
      makeHit('e2', 'evtx-v2', '2026-08-27T09:21:39Z', '20260909154554-LELCO1D-MAORTI1', {
        unmapped: {
          event_id: 30833,
          evtx_event_data: { ServerName: '\\LA-LLCP-DC01.llcp.com\\IPC$' },
        },
      }, ['s']),
      // 1149 RDP from 10.1.1.238 -> should merge into LA-LLCP-FS!
      makeHit('e3', 'evtx-v2', '2026-08-27T11:21:22Z', '20260909153636-LELCO1D-RAPATE1', {
        src_endpoint: { ip: '10.1.1.238' },
        actor: { user: { name: 'administrator', domain: 'llcp' } },
        unmapped: { event_id: 1149 },
      }),
      // 10028 DCOM from MAORTI1 -> 10.1.1.34
      makeHit('e4', 'evtx-v2', '2026-08-27T11:39:45Z', '20260909154554-LELCO1D-MAORTI1', {
        unmapped: {
          event_id: 10028,
          evtx_event_data: {
            param1: '10.1.1.34',
            param3: 'C:\\Users\\administrator\\Desktop\\netscan.exe',
          },
        },
      }),
      // ScreenConnect RMM session
      makeHit('e5', 'evtx-v2', '2026-08-27T12:20:22Z', '20260909154554-LELCO1D-MAORTI1', {
        unmapped: {
          event_id: 100,
          channel: 'Application',
          evtx_event_data: {
            _data_blob: 'Administrator Connected ScreenConnect.ClientService.exe',
          },
        },
      }),
      // ShellBags admin share browse -> 10.1.8.12
      makeHit('sb1', 'shellbags', '2026-08-27T12:54:53Z', '20260909154554-LELCO1D-MAORTI1', {
        actor: { user: { name: 'administrator' } },
        file: { path: '//10.1.8.12/c$' },
      }, ['s']),
      // Standalone quarantine host
      makeHit('q1', 'mft', '2026-08-27T11:18:02Z', '20260909141131-LELCO1D-ERBASA1', {
        file: { path: 'C:/ProgramData/Sentinel/Quarantine/ABCD.MAL' },
      }),
    ];

    const systems = [
      { id: 1, name: '20260909154554-LELCO1D-MAORTI1', hostname: 'LELCO1D-MAORTI1' },
      { id: 2, name: '20260909153636-LELCO1D-RAPATE1', hostname: 'LELCO1D-RAPATE1' },
      { id: 3, name: '20260909141131-LELCO1D-ERBASA1', hostname: 'LELCO1D-ERBASA1' },
    ];

    const graph = buildAttackGraph(events, systems);
    const fsNode = graph.nodes.find((n) => n.label === 'LA-LLCP-FS');
    expect(fsNode).toBeDefined();
    expect(fsNode?.kind).toBe('observed');
    expect(fsNode?.isCollected).toBe(false);
    expect(fsNode?.ips).toContain('10.1.1.238');
    // No duplicate bare IP node should exist!
    expect(graph.nodes.find((n) => n.label === '10.1.1.238')).toBeUndefined();

    const rmmNode = graph.nodes.find((n) => n.label === 'ScreenConnect Relay');
    expect(rmmNode?.kind).toBe('external');

    const maorti = graph.nodes.find((n) => n.label === 'LELCO1D-MAORTI1');
    expect(maorti?.column).toBe(1); // beachhead dual role (in + out)
    expect(maorti?.tools).toContain('netscan.exe');
    expect(maorti?.tools).toContain('ScreenConnect');

    const erbasa = graph.nodes.find((n) => n.label === 'LELCO1D-ERBASA1');
    expect(erbasa?.column).toBe(3); // standalone quarantine host
    expect(erbasa?.tactics).toContain('defense_evasion');

    // Edges include SMB Type 3, RDP (1149), SMB IPC$, DCOM / NetScan, Admin Share (C$), RMM C2 Session
    const protocols = graph.edges.map((e) => e.protocol);
    expect(protocols).toContain('SMB Type 3');
    expect(protocols).toContain('RDP (1149)');
    expect(protocols).toContain('SMB IPC$');
    expect(protocols).toContain('DCOM / NetScan');
    expect(protocols).toContain('Admin Share (C$)');
    expect(protocols).toContain('RMM C2 Session');

    // Replay steps exclude 1700-01-01 sentinel and stay strictly chronological
    expect(graph.replaySteps.length).toBeGreaterThanOrEqual(6);
    expect(graph.replaySteps.some((s) => s.timestampLabel.includes('1700'))).toBe(false);
    for (let i = 1; i < graph.replaySteps.length; i++) {
      expect(graph.replaySteps[i].timestampMs).toBeGreaterThanOrEqual(
        graph.replaySteps[i - 1].timestampMs
      );
    }

    // SVG export emits valid vector markup with node & edge labels
    const svg = buildAttackGraphSvg(graph, 'Beta IR Attack Graph');
    expect(svg.startsWith('<svg')).toBe(true);
    expect(svg).toContain('Beta IR Attack Graph');
    expect(svg).toContain('LA-LLCP-FS');
    expect(svg).toContain('SMB Type 3');
  });

  it('extracts Phase 2 multi-platform hops, milestones, custom edges, overlays, and Executive Brief', () => {
    const events: SearchResult[] = [
      // Outbound RDP Client 1024
      makeHit('p1', 'evtx-v2', '2026-08-27T10:00:00Z', 'WS-01', {
        unmapped: {
          channel: 'Microsoft-Windows-TerminalServices-RDPClient/Operational',
          event_id: 1024,
          evtx_event_data: { Value: 'SRV-DB01' },
        },
      }),
      // Explicit credentials 4648
      makeHit('p2', 'evtx-v2', '2026-08-27T10:05:00Z', 'WS-01', {
        unmapped: {
          channel: 'Security',
          event_id: 4648,
          evtx_event_data: { TargetServerName: 'SRV-FILE01' },
        },
      }),
      // PowerShell remoting
      makeHit('p3', 'evtx-v2', '2026-08-27T10:10:00Z', 'WS-01', {
        message: 'Invoke-Command -ComputerName SRV-APP01 -ScriptBlock { whoami }',
      }),
      // Mark of the Web HostUrl
      makeHit('p4', 'mft', '2026-08-27T09:50:00Z', 'WS-01', {
        unmapped: { host_url: 'https://evil.example.org/payload.zip' },
      }),
      // M365 / Entra BEC
      makeHit('p5', 'm365-ual', '2026-08-27T09:00:00Z', 'alice@acme.org', {
        src_endpoint: { ip: '198.51.100.77' },
        message: 'New-InboxRule forwarding enabled',
      }),
      // Linux SSH logon
      makeHit('p6', 'syslog', '2026-08-27T11:00:00Z', 'lin-web-01', {
        message: 'sshd[123]: Accepted publickey for root from 203.0.113.55 port 44123 ssh2',
      }),
    ];

    const milestones = [
      {
        id: 1,
        timestamp: '2026-08-27T08:30:00Z',
        title: 'Phishing email clicked',
        description: 'User opened invoice lure.',
        tactic: 'initial_access' as const,
        source_label: 'Phishing',
        host_name: 'Phishing Email',
        target_host: 'WS-01',
        created_by: null,
        created_at: null,
        updated_at: null,
      },
    ];

    const graph = buildAttackGraph(events, [{ id: 1, name: 'WS-01' }], {
      milestones,
      graphState: {
        node_positions: {},
        node_annotations: { 'host:WS-01': { badge: 'patient_zero' } },
        custom_edges: [
          {
            id: 'c1',
            sourceId: 'host:SRV-DB01',
            targetId: 'host:SRV-FILE01',
            label: 'Analyst hypothesis',
            tactic: 'exfiltration',
          },
        ],
        collection_checklist: [{ id: 'host:SRV-DB01', label: 'SRV-DB01' }],
        updated_at: null,
      },
      overlayDetections: [
        {
          id: 'det-1',
          time: '2026-08-27T12:00:00Z',
          rule_title: 'Suspicious PsExec Execution',
          rule_id: 'r1',
          level: 'high',
          computer: 'SRV-DET01',
          channel: 'System',
          event_id: '7045',
          system_name: 'SRV-DET01',
          severity_id: 4,
        },
      ],
    });

    const protocols = graph.edges.map((e) => e.protocol);
    expect(protocols).toContain('RDP Outbound');
    expect(protocols).toContain('Explicit Creds (4648)');
    expect(protocols).toContain('PSRemoting');
    expect(protocols).toContain('MOTW Download');
    expect(protocols).toContain('BEC Rule / OAuth');
    expect(protocols).toContain('SSH Logon');
    expect(protocols).toContain('Phishing email clicked');
    expect(protocols).toContain('Analyst hypothesis');

    expect(graph.nodes.find((n) => n.id === 'host:WS-01')?.badge).toBe('patient_zero');
    expect(graph.nodes.find((n) => n.id === 'host:SRV-DB01')?.inChecklist).toBe(true);
    expect(graph.nodes.find((n) => n.label === 'SRV-DET01')?.origin).toBe('detection');
    expect(graph.replaySteps.some((s) => s.isMilestone && s.title === 'Phishing email clicked')).toBe(true);

    const html = buildExecutiveBriefHtml({
      caseName: 'Acme IR',
      events,
      milestones,
      graph,
      graphState: {
        node_positions: {},
        node_annotations: { 'host:WS-01': { badge: 'patient_zero' } },
        custom_edges: [],
        collection_checklist: [{ id: 'host:SRV-DB01', label: 'SRV-DB01' }],
        updated_at: null,
      },
      latestCommentsByKey: {},
    });
    expect(html).toContain('<!doctype html>');
    expect(html).toContain('Executive Incident Brief — Acme IR');
    expect(html).toContain('Phishing email clicked');
    expect(html).toContain('Recommended Follow-Up Collection');
    expect(html).toContain('<svg');
  });
});
