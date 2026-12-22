import React from 'react';
import { Shield, Bug, Play, Octagon, AlertTriangle, Tag } from 'lucide-react';
import { ArtifactSource, DetailFormatter, convertWindowsFileTime } from './types';

/** OCSF unmapped object for defender (MP log) */
interface DefenderUnmapped {
  event_type?: string;
  av_signature?: string;
  detection_type?: string;
  process_info?: {
    pid?: string;
    process_id?: string;
    process_start?: string;
  };
  file_path?: string;
  cmdline?: string;
  service_action?: string;
  service_name?: string;
  service_id?: string;
  message?: string;
  version_info?: { product?: string };
  imagepath?: string;
  processid?: string;
  taint_info?: {
    parents?: Array<{ path: string; pid: string }>;
  };
  threat_name?: string;
  resource_path?: string;
  process_image_name?: string;
  process_id?: string;
  scan_count?: number;
  max_time_file?: string;
}

interface DefenderSource extends ArtifactSource {
  /** OCSF: prefer unmapped for all artifact-specific fields */
  unmapped?: DefenderUnmapped;
  /** OCSF finding_info (Detection Finding events; preferred over finding) */
  finding_info?: { uid?: string; title?: string; desc?: string };
  /** OCSF finding (legacy; prefer finding_info) */
  finding?: { title?: string; desc?: string };
  /** OCSF process (Process Activity events) */
  process?: { name?: string; command_line?: string; pid?: string | number };
  /** Flat shape (legacy / fallback) */
  event_type?: string;
  av_signature?: string;
  detection_type?: string;
  process_info?: {
    pid?: string;
    process_id?: string;
    process_start?: string;
  };
  file_path?: string;
  cmdline?: string;
  service_action?: string;
  service_name?: string;
  service_id?: string;
  message?: string;
  version_info?: { product?: string };
  imagepath?: string;
  processid?: string;
  taint_info?: {
    parents?: Array<{ path: string; pid: string }>;
  };
  threat_name?: string;
  resource_path?: string;
  process_image_name?: string;
  process_id?: string;
  scan_count?: number;
  max_time_file?: string;
}

/** Resolve a field from OCSF unmapped or top-level (flat) for defender records. */
function getDefenderField<T>(source: DefenderSource, key: keyof DefenderUnmapped): T | undefined {
  const u = source.unmapped;
  const flat = source as Record<string, unknown>;
  if (u && key in u && (u as Record<string, unknown>)[key] !== undefined) {
    return (u as Record<string, unknown>)[key] as T;
  }
  return flat[key] as T | undefined;
}

/** Human-readable one-line summary for Defender events (timeline/list view). */
function defenderSummary(source: DefenderSource): string {
  const event_type = getDefenderField<string>(source, 'event_type') ?? source.event_type ?? '';
  const av_signature = getDefenderField<string>(source, 'av_signature') ?? source.av_signature ?? source.finding_info?.title ?? source.finding?.title ?? '';
  const detection_type = getDefenderField<string>(source, 'detection_type') ?? source.detection_type;
  const file_path = getDefenderField<string>(source, 'file_path') ?? source.file_path ?? source.finding_info?.desc ?? source.finding?.desc;
  const cmdline = getDefenderField<string>(source, 'cmdline') ?? source.cmdline;
  const process_info = getDefenderField<DefenderUnmapped['process_info']>(source, 'process_info') ?? source.process_info;
  const service_action = getDefenderField<string>(source, 'service_action') ?? source.service_action;
  const service_name = getDefenderField<string>(source, 'service_name') ?? source.service_name;
  const version_info = getDefenderField<{ product?: string }>(source, 'version_info') ?? source.version_info;
  const threat_name = getDefenderField<string>(source, 'threat_name') ?? source.threat_name;
  const resource_path = getDefenderField<string>(source, 'resource_path') ?? source.resource_path ?? source.finding_info?.desc ?? source.finding?.desc;
  const process_image_name = getDefenderField<string>(source, 'process_image_name') ?? source.process_image_name ?? source.process?.name;
  const process_id = getDefenderField<string>(source, 'process_id') ?? source.process_id ?? source.process?.pid?.toString();
  const scan_count = getDefenderField<number>(source, 'scan_count') ?? source.scan_count;
  const max_time_file = getDefenderField<string>(source, 'max_time_file') ?? source.max_time_file;

  const fileOrTarget = (() => {
    if (file_path) return file_path.split(/[/\\]/).pop() ?? file_path;
    if (cmdline) return cmdline.length > 60 ? cmdline.slice(0, 57) + '...' : cmdline;
    return null;
  })();

  if (event_type === 'Detection' || event_type === 'Detection_add') {
    const target = detection_type === 'process'
      ? `process (PID ${process_info?.pid ?? process_info?.process_id ?? '?'})`
      : detection_type === 'cmdline'
        ? (cmdline ? `command: ${cmdline.length > 50 ? cmdline.slice(0, 47) + '...' : cmdline}` : 'command line')
        : fileOrTarget
          ? `file ${fileOrTarget}`
          : 'file';
    const sig = av_signature || 'Unknown signature';
    return `Windows Defender detected ${sig} on ${target}.`;
  }
  if (event_type === 'Service') {
    const action = service_action === 'started' ? 'started' : 'stopped';
    const svc = service_name ? ` (${service_name})` : '';
    return `Windows Defender service ${action}${svc}.`;
  }
  if (event_type === 'Version') {
    const product = version_info?.product ?? 'Unknown';
    return `Windows Defender version update: ${product}.`;
  }
  if (event_type === 'BMTelemetry') {
    const img = getDefenderField<string>(source, 'imagepath') ?? source.imagepath ?? source.process?.name ?? 'process';
    const pid = getDefenderField<string>(source, 'processid') ?? source.processid ?? source.process?.pid ?? '?';
    return `Defender telemetry: process ${img} (PID ${pid}).`;
  }
  if (event_type === 'ResourceScan') {
    const threat = threat_name ?? 'Threat';
    const path = resource_path ? resource_path.split(/[/\\]/).pop() ?? resource_path : 'resource';
    return `Windows Defender resource scan: ${threat} on ${path}.`;
  }
  if (event_type === 'EstimatedImpact') {
    const proc = process_image_name ?? 'process';
    const count = scan_count ?? 0;
    const file = max_time_file ? max_time_file.split(/[/\\]/).pop() : 'file';
    return `Defender estimated impact: ${proc} (PID ${process_id}) accessed ${count} files; longest: ${file}.`;
  }
  return event_type ? `Windows Defender: ${event_type}.` : `Windows Defender event.`;
}

export const defenderFormatter: DetailFormatter<DefenderSource> = {
  icon: React.createElement(Shield, { className: "h-4 w-4 text-blue-500" }),
  formatSummary: defenderSummary,
  format: (source) => {
    const event_type = getDefenderField<string>(source, 'event_type') ?? source.event_type ?? '';
    const av_signature = getDefenderField<string>(source, 'av_signature') ?? source.av_signature ?? source.finding_info?.title ?? source.finding?.title;
    const detection_type = getDefenderField<string>(source, 'detection_type') ?? source.detection_type;
    const process_info = getDefenderField<DefenderUnmapped['process_info']>(source, 'process_info') ?? source.process_info;
    const file_path = getDefenderField<string>(source, 'file_path') ?? source.file_path ?? source.finding_info?.desc ?? source.finding?.desc;
    const cmdline = getDefenderField<string>(source, 'cmdline') ?? source.cmdline;
    const service_action = getDefenderField<string>(source, 'service_action') ?? source.service_action;
    const service_name = getDefenderField<string>(source, 'service_name') ?? source.service_name;
    const service_id = getDefenderField<string>(source, 'service_id') ?? source.service_id;
    const message = getDefenderField<string>(source, 'message') ?? source.message;
    const version_info = getDefenderField<{ product?: string }>(source, 'version_info') ?? source.version_info;
    const imagepath = getDefenderField<string>(source, 'imagepath') ?? source.imagepath ?? source.process?.name;
    const processid = getDefenderField<string>(source, 'processid') ?? source.processid ?? source.process?.pid?.toString();
    const taint_info = getDefenderField<DefenderUnmapped['taint_info']>(source, 'taint_info') ?? source.taint_info;
    const threat_name = getDefenderField<string>(source, 'threat_name') ?? source.threat_name;
    const resource_path = getDefenderField<string>(source, 'resource_path') ?? source.resource_path;
    const process_image_name = getDefenderField<string>(source, 'process_image_name') ?? source.process_image_name ?? source.process?.name;
    const process_id = getDefenderField<string>(source, 'process_id') ?? source.process_id ?? source.process?.pid?.toString();
    const scan_count = getDefenderField<number>(source, 'scan_count') ?? source.scan_count;
    const max_time_file = getDefenderField<string>(source, 'max_time_file') ?? source.max_time_file;

    if (event_type === 'Detection' || event_type === 'Detection_add') {
      return React.createElement("div", { className: "flex flex-col gap-1" },
        React.createElement("div", { className: "flex items-center gap-2" },
          React.createElement(Bug, { className: "h-4 w-4 text-red-500" }),
          React.createElement("span", { className: "font-medium" }, av_signature)
        ),
        React.createElement("div", { className: "text-sm text-gray-600" },
          React.createElement("span", { className: "bg-blue-100 text-blue-800 px-2 py-0.5 rounded-full text-xs" },
            detection_type === 'process' ? 'Process' : (detection_type === 'cmdline' ? 'CmdLine' : 'File')
          )
        ),
        React.createElement("div", { className: "text-xs text-gray-500" },
          detection_type === 'process' ?
            React.createElement(React.Fragment, null,
              `PID: ${process_info?.pid ?? ''}`,
              process_info?.process_id && ` (ID: ${process_info.process_id})`,
              process_info?.process_start &&
                ` (Started: ${convertWindowsFileTime(process_info.process_start)})`
            ) :
            (file_path || cmdline || 'No path')
        )
      );
    }
    if (event_type === 'Service') {
      return React.createElement("div", { className: "flex flex-col gap-1" },
        React.createElement("div", { className: "flex items-center gap-2" },
          service_action === 'started' ?
            React.createElement(Play, { className: "h-4 w-4 text-green-500", fill: "currentColor" }) :
            React.createElement(Octagon, { className: "h-4 w-4 text-red-500" }),
          React.createElement("span", { className: "font-medium" },
            `Windows Defender ${service_action === 'started' ? 'Service started' : 'Service stopped'}`
          )
        ),
        service_name && React.createElement("div", { className: "text-sm text-gray-600" },
          React.createElement("span", { className: "bg-blue-100 text-blue-800 px-2 py-0.5 rounded-full text-xs" },
            service_name
          ),
          service_id && React.createElement("span", { className: "text-xs text-gray-500 ml-2" },
            `(${service_id})`
          )
        ),
        React.createElement("div", { className: "text-xs text-gray-400 mt-1" },
          message?.replace('started - ', '')
        )
      );
    }
    if (event_type === 'Version') {
      return React.createElement("div", { className: "flex items-center gap-2" },
        React.createElement(Bug, { className: "h-4 w-4 text-green-500" }),
        React.createElement("span", null, `Version Update: ${version_info?.product ?? 'Unknown'}`)
      );
    }
    if (event_type === 'BMTelemetry') {
      return React.createElement("div", { className: "flex flex-col gap-1" },
        React.createElement("div", { className: "flex items-center gap-2" },
          React.createElement(Play, { className: "h-4 w-4 text-blue-500" }),
          React.createElement("span", { className: "font-medium" },
            "BMTelemetry | Process ",
            React.createElement("span", { className: "font-mono" }, imagepath),
            ` (PID: ${processid})`
          )
        ),
        taint_info?.parents?.[0] && React.createElement("div", { className: "text-sm text-gray-600" },
          React.createElement("div", { className: "flex items-center gap-1" },
            React.createElement("span", null, "Parent process "),
            React.createElement("span", { className: "font-mono" }, taint_info.parents[0].path),
            ` (PID: ${taint_info.parents[0].pid})`
          )
        )
      );
    }
    if (event_type === 'ResourceScan') {
      return React.createElement("div", { className: "flex flex-col gap-1" },
        React.createElement("div", { className: "flex items-center gap-2" },
          React.createElement(Bug, { className: "h-4 w-4 text-red-500" }),
          React.createElement("span", { className: "font-medium" },
            "Resource Scan | ",
            threat_name,
            " detected on ",
            React.createElement("span", { className: "font-mono" }, resource_path ?? source.finding_info?.desc ?? source.finding?.desc)
          )
        )
      );
    }
    if (event_type === 'EstimatedImpact') {
      return React.createElement("div", { className: "flex items-center gap-2" },
        React.createElement(AlertTriangle, { className: "h-4 w-4 text-yellow-500" }),
        React.createElement("div", { className: "flex-1 min-w-0" },
          React.createElement("span", { className: "font-medium break-all" },
            "EstimatedImpact | ",
            React.createElement("span", { className: "font-mono" }, process_image_name),
            ` (PID: ${process_id}) accessed ${scan_count} files | Longest accessed file: `,
            React.createElement("span", { className: "font-mono" }, max_time_file)
          )
        )
      );
    }
    return React.createElement("div", { className: "flex flex-col gap-1" },
      React.createElement("div", { className: "flex items-center gap-2" },
        React.createElement(Tag, { className: "h-4 w-4 text-gray-500" }),
        React.createElement("span", { className: "font-medium" }, event_type || source.finding_info?.title || source.finding?.title || 'Defender')
      )
    );
  },
};