import React from 'react';
import { FileText, Network, Shield, Terminal } from 'lucide-react';
import {
  evtxEventSummary,
  hasActionDescription,
} from '@/lib/action-description';
import {
  getEvtxChannel,
  getEvtxEventId,
  isDefenderOperationalChannel,
  isRdpClientOutboundEvent,
  isRdpInbound1149,
  mergeEvtxEventIntoSource,
  parsePowerShellHostApplication,
  summarizeRdpClientEvtx,
  summarizeRdpInbound1149,
  type EvtxEventDataShape,
  type EvtxHitSource,
} from '@/lib/evtx-normalize';
import { ArtifactSource, DetailFormatter } from './types';

/** OCSF-shaped EVTX hit (from evtx_ocsf); prefer when present. */
interface EvtxOcsfShape {
  class_uid?: number;
  type_uid?: number;
  disposition_id?: number;
  actor?: { user?: { name?: string } };
  src_endpoint?: { ip?: string; port?: number | string; hostname?: string; name?: string };
  dst_endpoint?: { ip?: string; port?: number | string; hostname?: string; name?: string };
  device?: { name?: string };
  message?: string;
  unmapped?: {
    event_id?: number;
    channel?: string;
    logon_type?: number;
    is_rdp?: boolean;
    rdp_role?: string;
    rdp_server?: string;
    rdp_disconnect_reason?: number;
    firewall_change_activity?: string;
    firewall_rule_name?: string;
    firewall_rule_id?: string;
    firewall_profile?: string;
    evtx_event_data?: Record<string, unknown>;
  };
}

interface EvtxSource extends ArtifactSource, EvtxOcsfShape {
  Event?: {
    System?: {
      EventID: number;
      Channel: string;
      Computer: string;
    };
    UserData?: {
      EventXML?: {
        Param1?: string;  // Username
        Param2?: string;  // Domain
        Param3?: string;  // Source IP
      };
      LogFileCleared?: {
        SubjectUserName?: string;
        SubjectDomainName?: string;
        Channel?: string;
        SubjectLogonId?: string;
      };
    };
    EventData?: {
      'Product Name'?: string;
      'Threat Name'?: string;
      'Category Name'?: string;
      'Severity Name'?: string;
      'Process Name'?: string;
      'Detection User'?: string;
      'Path'?: string;
      'Source Name'?: string;
      'Action Name'?: string;
      'Remediation User'?: string;
      'Error Description'?: string;
      'Status Code'?: string;
      'Additional Actions String'?: string;
      Data?: string[];
    };
  };
}

// Formatter for outbound RDPClient Operational (1024 trying / 1025 connected)
const formatRdpClientOutbound = (source: EvtxSource) => {
  const summary = summarizeRdpClientEvtx(source as EvtxHitSource);
  if (!summary) return null;
  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(Network, { className: "h-4 w-4 text-blue-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" }, summary)
    )
  );
};

// Formatter for inbound RDP 1149 (RCM / LSM)
const formatRdpInbound1149 = (source: EvtxSource) => {
  const summary = summarizeRdpInbound1149(source as EvtxHitSource);
  if (!summary) return null;
  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(Network, { className: "h-4 w-4 text-blue-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" }, summary)
    )
  );
};

// Legacy raw-Event formatter for 1149 (falls back to OCSF summarize)
const format1149 = (source: EvtxSource) => {
  const ocsf = formatRdpInbound1149(source);
  if (ocsf) return ocsf;
  const userData = source.Event?.UserData?.EventXML;
  const systemData = source.Event?.System;
  if (!userData || !systemData) return null;

  const username = userData.Param1;
  const domain = userData.Param2;
  const sourceIP = userData.Param3;
  const computer = systemData.Computer;
  const host =
    typeof computer === 'string' && computer.includes('.')
      ? computer.split('.', 1)[0]
      : computer;
  const userPart =
    domain && username ? `${domain}\\${username}` : username || '';
  const text = userPart
    ? `RDP logon from ${sourceIP} to ${host} as ${userPart}`
    : `RDP logon from ${sourceIP} to ${host}`;

  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(Network, { className: "h-4 w-4 text-blue-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" }, text)
    )
  );
};

// Formatter for Event ID 1116 (Windows Defender Detection)
const format1116 = (source: EvtxSource) => {
  const eventData = source.Event?.EventData;
  const systemData = source.Event?.System;
  if (!eventData || !systemData) return null;

  const threatName = eventData['Threat Name'];
  const category = eventData['Category Name'];
  const severity = eventData['Severity Name'];
  const process = eventData['Process Name'];
  const user = eventData['Detection User'];
  const path = eventData['Path']?.replace('file:_', '');
  const detectionSource = eventData['Source Name'];

  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(Shield, { className: "h-4 w-4 text-red-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" },
        `EID ${systemData.EventID} | ${threatName} (${category}/${severity}) detected by ${detectionSource} in process ${process} run by ${user} accessing ${path}`
      )
    )
  );
};

// Formatter for Event ID 1117 (Windows Defender Remediation)
const format1117 = (source: EvtxSource) => {
  const eventData = source.Event?.EventData;
  const systemData = source.Event?.System;
  if (!eventData || !systemData) return null;

  const threatName = eventData['Threat Name'];
  const action = eventData['Action Name'];
  const path = eventData['Path']?.replace('file:_', '');
  const user = eventData['Detection User'];

  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(Shield, { className: "h-4 w-4 text-green-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" },
        `EID ${systemData.EventID} | ${action} action taken on ${path} (${threatName}) | Run by ${user} `
      )
    )
  );
};

// Formatter for Event ID 104 (System Event Log Cleared)
const format104 = (source: EvtxSource) => {
  const userData = source.Event?.UserData?.LogFileCleared;
  const systemData = source.Event?.System;
  if (!userData || !systemData) return null;

  const username = userData.SubjectUserName;
  const domain = userData.SubjectDomainName;

  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(FileText, { className: "h-4 w-4 text-red-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" },
        `EID ${systemData.EventID} | System event logs cleared by ${domain}\\${username}`
      )
    )
  );
};

// Formatter for Event ID 1102 (Security Event Log Cleared)
const format1102 = (source: EvtxSource) => {
  const userData = source.Event?.UserData?.LogFileCleared;
  const systemData = source.Event?.System;
  if (!userData || !systemData) return null;

  const username = userData.SubjectUserName;
  const domain = userData.SubjectDomainName;
  const logonId = userData.SubjectLogonId;

  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(FileText, { className: "h-4 w-4 text-red-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" },
        `EID ${systemData.EventID} | Security event logs cleared by ${domain}\\${username} (LogonID: ${logonId})`
      )
    )
  );
};

// Formatter for Event ID 400 (PowerShell Command Execution)
const format400 = (source: EvtxSource) => {
  const eventData = source.Event?.EventData as EvtxEventDataShape | undefined;
  const systemData = source.Event?.System;
  if (!eventData || !systemData) return null;
  if (systemData.Channel !== 'Windows PowerShell') return null;

  const hostApplication = parsePowerShellHostApplication(eventData);
  if (!hostApplication) return null;

  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(Terminal, { className: "h-4 w-4 text-blue-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" },
        `EID ${systemData.EventID} | PowerShell command executed: ${hostApplication}`
      )
    )
  );
};

// Formatter for Event ID 403 (PowerShell Engine State Change)
const format403 = (source: EvtxSource) => {
  const eventData = source.Event?.EventData as EvtxEventDataShape | undefined;
  const systemData = source.Event?.System;
  if (!eventData?.Data || !systemData) return null;

  const hostApplication = parsePowerShellHostApplication(eventData);
  const newState = (Array.isArray(eventData.Data) ? eventData.Data[0] : '') || '';
  const prevState = (Array.isArray(eventData.Data) ? eventData.Data[1] : '') || '';

  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(Terminal, { className: "h-4 w-4 text-blue-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" },
        `EID ${systemData.EventID} | PowerShell engine state changed from ${prevState} to ${newState} | Command: ${hostApplication}`
      )
    )
  );
};

// Formatter for Event ID 600 (PowerShell provider / host lifecycle; includes HostApplication)
const format600 = (source: EvtxSource) => {
  const eventData = source.Event?.EventData as EvtxEventDataShape | undefined;
  const systemData = source.Event?.System;
  if (!eventData || !systemData) return null;
  if (systemData.Channel !== 'Windows PowerShell') return null;

  const hostApplication = parsePowerShellHostApplication(eventData);
  if (!hostApplication) return null;

  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(Terminal, { className: "h-4 w-4 text-blue-500" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" },
        `EID ${systemData.EventID} | PowerShell host context: ${hostApplication}`
      )
    )
  );
};

function formatClass1008Generic(
  eventId: number | undefined,
  channel: string | undefined,
  deviceName: string | undefined
) {
  const channelPart = channel ? ` | ${channel}` : '';
  return React.createElement("div", { className: "flex items-center gap-2" },
    React.createElement(FileText, { className: "h-4 w-4 text-muted-foreground" }),
    React.createElement("div", { className: "flex-1 min-w-0" },
      React.createElement("span", { className: "font-medium break-all" },
        `Event ${eventId}${channelPart}${deviceName ? ` | ${deviceName}` : ""}`.trim()
      )
    )
  );
}

function cataloguedActionLine(
  source: Record<string, unknown>,
  deviceName?: string
): string {
  const sentence = evtxEventSummary(source);
  const eid = getEvtxEventId(source);
  const eidPart = eid != null ? `EID ${eid} | ` : '';
  const hostPart = deviceName ? ` | ${deviceName}` : '';
  return `${eidPart}${sentence}${hostPart}`.trim();
}

export const evtxFormatter: DetailFormatter<EvtxSource> = {
  icon: React.createElement(FileText, { className: "h-4 w-4 text-purple-500" }),
  formatSummary: (source) => {
    const merged = mergeEvtxEventIntoSource(source as EvtxHitSource) as EvtxSource;
    if (!hasActionDescription(merged as Record<string, unknown>)) return '';
    return cataloguedActionLine(merged as Record<string, unknown>);
  },
  format: (source) => {
    const merged = mergeEvtxEventIntoSource(source as EvtxHitSource) as EvtxSource;
    // Prefer OCSF-shaped hit (class_uid, unmapped.event_id, actor, src_endpoint)
    const classUid = merged.class_uid;
    const unmapped = merged.unmapped ?? {};
    const eventId = unmapped.event_id; // legacy; prefer resolvedEid from metadata / helpers below
    const channel = unmapped.channel;
    const logonType = unmapped.logon_type;
    const actorName = merged.actor?.user?.name;
    const srcIp = merged.src_endpoint?.ip;
    const deviceName = merged.device?.name;

    const resolvedEid =
      getEvtxEventId(merged as EvtxHitSource) ??
      (typeof merged.Event?.System?.EventID === 'number'
        ? merged.Event?.System?.EventID
        : undefined);
    const resolvedChannel =
      getEvtxChannel(merged as EvtxHitSource) ?? merged.Event?.System?.Channel;

    if (hasActionDescription(merged as Record<string, unknown>)) {
      const isRdp =
        classUid === 4005 ||
        resolvedEid === 4624 &&
          ((merged.unmapped as { is_rdp?: boolean } | undefined)?.is_rdp === true ||
            merged.logon_type_id === 10 ||
            unmapped.logon_type === 10);
      const icon = isRdp
        ? React.createElement(Network, { className: "h-4 w-4 text-blue-500" })
        : React.createElement(FileText, { className: "h-4 w-4 text-purple-500" });
      return React.createElement("div", { className: "flex items-center gap-2" },
        icon,
        React.createElement("div", { className: "flex-1 min-w-0" },
          React.createElement("span", { className: "font-medium break-all" },
            cataloguedActionLine(merged as Record<string, unknown>, deviceName)
          )
        )
      );
    }

    if (classUid === 1008) {
      const eid = resolvedEid;
      const ch = resolvedChannel;
      if (eid === 400) {
        const r = format400(merged);
        if (r) return r;
      }
      if (eid === 403) {
        const r = format403(merged);
        if (r) return r;
      }
      if (eid === 600) {
        const r = format600(merged);
        if (r) return r;
      }
      if (eid === 1116 && isDefenderOperationalChannel(ch)) {
        const r = format1116(merged);
        if (r) return r;
      }
      if (eid === 1117 && isDefenderOperationalChannel(ch)) {
        const r = format1117(merged);
        if (r) return r;
      }
      return formatClass1008Generic(eid, ch ?? channel, deviceName);
    }

    if (isRdpClientOutboundEvent(merged as EvtxHitSource)) {
      const r = formatRdpClientOutbound(merged);
      if (r) return r;
    }

    if (isRdpInbound1149(merged as EvtxHitSource)) {
      const r = formatRdpInbound1149(merged);
      if (r) return r;
    }

    const displayEidEarly =
      resolvedEid ?? (typeof eventId === 'number' ? eventId : undefined);
    const firewallEids = new Set([4946, 4947, 4948, 4950, 4954, 4956, 4957, 4958]);
    if (
      classUid === 4001 ||
      (displayEidEarly != null && firewallEids.has(displayEidEarly))
    ) {
      const ruleName =
        typeof unmapped.firewall_rule_name === 'string'
          ? unmapped.firewall_rule_name
          : undefined;
      const activity =
        typeof unmapped.firewall_change_activity === 'string'
          ? unmapped.firewall_change_activity
          : undefined;
      const msg =
        typeof merged.message === 'string' && merged.message.trim()
          ? merged.message
          : `Firewall policy ${activity || 'change'}${ruleName ? `: ${ruleName}` : ''}`;
      const eidPart = displayEidEarly != null ? `EID ${displayEidEarly} | ` : '';
      return React.createElement("div", { className: "flex items-center gap-2" },
        React.createElement(Network, { className: "h-4 w-4 text-emerald-600" }),
        React.createElement("div", { className: "flex-1 min-w-0" },
          React.createElement("span", { className: "font-medium break-all" },
            `${eidPart}${msg}${deviceName ? ` | ${deviceName}` : ""}`.trim()
          )
        )
      );
    }

    if (
      classUid != null &&
      (resolvedEid != null ||
        resolvedChannel != null ||
        eventId != null ||
        channel != null)
    ) {
      // OCSF path: Process (1007), File (1001), Registry (201001), DNS (4003), Network (4001), RDP (4005), Auth (3002)
      const displayEid = resolvedEid ?? (typeof eventId === 'number' ? eventId : undefined);
      const displayChannel = resolvedChannel ?? (typeof channel === 'string' ? channel : undefined);
      const eidPart = displayEid != null ? `EID ${displayEid} | ` : "";
      const channelPart = displayChannel ? ` ${displayChannel}` : "";
      const rec = merged as Record<string, unknown>;
      const proc = (rec.process as Record<string, unknown> | undefined) ?? {};
      const procFile = (proc.file as Record<string, unknown> | undefined) ?? {};
      const parentProc = (proc.parent_process as Record<string, unknown> | undefined) ?? {};
      const actorProc = ((rec.actor as Record<string, unknown> | undefined)?.process as Record<string, unknown> | undefined) ?? {};
      const fileObj = (rec.file as Record<string, unknown> | undefined) ?? {};
      const regKey = (rec.reg_key as Record<string, unknown> | undefined) ?? {};
      const regVal = (rec.reg_value as Record<string, unknown> | undefined) ?? {};
      const queryObj = (rec.query as Record<string, unknown> | undefined) ?? {};
      const connInfo = (rec.connection_info as Record<string, unknown> | undefined) ?? {};
      const evData = (merged.unmapped?.evtx_event_data as Record<string, unknown> | undefined) ?? {};
      const isSysmon = Boolean(displayChannel && displayChannel.toLowerCase().includes('sysmon'));
      const cmdLine = String(proc.cmd_line ?? proc.command_line ?? evData.CommandLine ?? '').trim();

      // Security 4688 / 4689 or Sysmon 1/5/6/7/8/10/25 (OCSF 1007 or legacy 1008)
      if (
        classUid === 1007 ||
        displayEid === 4688 ||
        displayEid === 4689 ||
        (isSysmon && [1, 5, 6, 7, 8, 10, 25].includes(displayEid ?? -1))
      ) {
        const procLabel = String(
          proc.name || procFile.path || evData.NewProcessName || evData.Image || evData.TargetImage || evData.ImageLoaded || fileObj.name || ''
        ).trim();
        const parentLabel = String(
          parentProc.name || actorProc.name || evData.ParentImage || evData.ParentProcessName || evData.SourceImage || ''
        ).trim();
        const activityLabel =
          displayEid === 4689 || displayEid === 5 ? 'Process exit'
            : displayEid === 6 ? 'Driver load'
            : displayEid === 7 ? 'Image load'
            : displayEid === 8 ? 'Remote thread'
            : displayEid === 10 ? 'Process access'
            : displayEid === 25 ? 'Process tamper'
            : 'Process launch';
        return React.createElement(
          "div",
          { className: "flex flex-col gap-0.5 min-w-0" },
          React.createElement(
            "div",
            { className: "flex flex-wrap items-center gap-1.5 min-w-0" },
            React.createElement(Terminal, { className: "h-3.5 w-3.5 shrink-0 text-teal-400" }),
            React.createElement(
              "span",
              { className: "font-medium text-xs text-foreground break-all" },
              `${eidPart}${activityLabel}${procLabel ? `: ${procLabel}` : ""}${parentLabel ? ` ← ${parentLabel}` : ""}`
            )
          ),
          cmdLine
            ? React.createElement(
                "span",
                { className: "font-mono text-[11px] text-muted-foreground break-all line-clamp-2" },
                cmdLine
              )
            : null
        );
      }

      // Sysmon 3 / Network Activity 4001
      if (classUid === 4001 && (merged.dst_endpoint || evData.DestinationIp)) {
        const dst = String(merged.dst_endpoint?.ip ?? evData.DestinationIp ?? merged.dst_endpoint?.hostname ?? '').trim();
        const dstPort = merged.dst_endpoint?.port ?? evData.DestinationPort;
        const proto = String(connInfo.protocol_name ?? evData.Protocol ?? '').toUpperCase();
        const procName = String(proc.name ?? evData.Image ?? '').trim();
        return React.createElement(
          "div",
          { className: "flex flex-wrap items-center gap-1.5 min-w-0" },
          React.createElement(Network, { className: "h-3.5 w-3.5 shrink-0 text-blue-400" }),
          React.createElement(
            "span",
            { className: "font-medium text-xs text-foreground break-all" },
            `${eidPart}${proto ? `${proto} ` : ""}${procName ? `${procName} → ` : ""}${dst}${dstPort != null ? `:${dstPort}` : ""}`
          )
        );
      }

      // Sysmon 22 / DNS Activity 4003
      if (classUid === 4003 || (isSysmon && displayEid === 22)) {
        const q = String(queryObj.hostname ?? evData.QueryName ?? '').trim();
        const procName = String(proc.name ?? evData.Image ?? '').trim();
        return React.createElement(
          "div",
          { className: "flex flex-wrap items-center gap-1.5 min-w-0" },
          React.createElement(Network, { className: "h-3.5 w-3.5 shrink-0 text-cyan-400" }),
          React.createElement(
            "span",
            { className: "font-medium text-xs text-foreground break-all" },
            `${eidPart}DNS Query${q ? `: ${q}` : ""}${procName ? ` (${procName})` : ""}`
          )
        );
      }

      // Sysmon 11/15/23/26 / File Activity 1001
      if (classUid === 1001 || (isSysmon && [11, 15, 23, 26].includes(displayEid ?? -1))) {
        const targetFile = String(fileObj.path ?? fileObj.name ?? evData.TargetFilename ?? '').trim();
        return React.createElement(
          "div",
          { className: "flex flex-wrap items-center gap-1.5 min-w-0" },
          React.createElement(FileText, { className: "h-3.5 w-3.5 shrink-0 text-blue-400" }),
          React.createElement(
            "span",
            { className: "font-mono text-xs text-foreground break-all" },
            `${eidPart}File: ${targetFile || "—"}`
          )
        );
      }

      // Sysmon 12/13/14 / Registry Activity 201001
      if (classUid === 201001 || (isSysmon && [12, 13, 14].includes(displayEid ?? -1))) {
        const targetObj = String(regVal.path ?? regKey.path ?? evData.TargetObject ?? '').trim();
        const details = String(regVal.data ?? evData.Details ?? '').trim();
        return React.createElement(
          "div",
          { className: "flex flex-col gap-0.5 min-w-0" },
          React.createElement(
            "span",
            { className: "font-mono text-xs text-foreground break-all" },
            `${eidPart}Reg: ${targetObj || "—"}`
          ),
          details
            ? React.createElement("span", { className: "font-mono text-[11px] text-muted-foreground break-all line-clamp-1" }, details)
            : null
        );
      }

      // OCSF path: RDP (4005) vs Authentication (3002)
      const icon = classUid === 4005
        ? React.createElement(Network, { className: "h-4 w-4 text-blue-500" })
        : React.createElement(FileText, { className: "h-4 w-4 text-purple-500" });
      const typeLabel = classUid === 4005 ? "RDP" : (merged.disposition_id === 2 ? "Failed logon" : "Logon");
      const userPart = actorName ? ` ${actorName}` : "";
      const ipPart = srcIp ? ` from ${srcIp}` : "";
      const logonPart = logonType != null && classUid === 3002 && merged.disposition_id !== 2 ? ` (Type ${logonType})` : "";
      return React.createElement("div", { className: "flex items-center gap-2" },
        icon,
        React.createElement("div", { className: "flex-1 min-w-0" },
          React.createElement("span", { className: "font-medium break-all" },
            `${eidPart}${typeLabel}${logonPart}${userPart}${ipPart}${channelPart}${deviceName ? ` | ${deviceName}` : ""}`.trim()
          )
        )
      );
    }

    // Fallback: raw Event shape (backwards compatibility)
    const eventData = merged.Event?.System;
    if (!eventData) return null;

    switch (eventData.EventID) {
      case 1024:
      case 1025: {
        const r = formatRdpClientOutbound(merged);
        if (r) return r;
        break;
      }
      case 1149:
        return format1149(merged);
      case 1116:
        return format1116(merged);
      case 1117:
        return format1117(merged);
      case 104:
        return format104(merged);
      case 1102:
        return format1102(merged);
      case 400:
        return format400(merged);
      case 403:
        return format403(merged);
      case 600:
        return format600(merged);
      default:
        return React.createElement("div", { className: "flex items-center gap-2" },
          React.createElement("div", { className: "flex-1 min-w-0" },
            React.createElement("span", { className: "font-medium break-all" },
              `Event ${eventData.EventID} | ${eventData.Channel} | ${eventData.Computer}`
            )
          )
        );
    }
  },
}; 