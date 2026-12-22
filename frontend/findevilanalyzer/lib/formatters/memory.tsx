import React from 'react';
import { MemoryStick } from 'lucide-react';
import { DetailFormatter, getUnmappedFields, type ArtifactSource } from './types';

function processBlock(source: ArtifactSource): {
  name?: string;
  pid?: number | string;
  cmd_line?: string;
  command_line?: string;
} {
  return (source.process as {
    name?: string;
    pid?: number | string;
    cmd_line?: string;
    command_line?: string;
  }) || {};
}

function endpointLabel(
  endpoint: { ip?: string; port?: number | string } | undefined
): string {
  if (!endpoint) return '';
  const ip = endpoint.ip != null ? String(endpoint.ip) : '';
  const port = endpoint.port != null ? String(endpoint.port) : '';
  if (ip && port) return `${ip}:${port}`;
  return ip || port;
}

export function memorySummary(source: ArtifactSource): string {
  const process = processBlock(source);
  const unmapped = getUnmappedFields(source);
  const kind = String(source.kind || unmapped.kind || 'process');
  const name = String(process.name || 'unknown');
  const pid = process.pid != null ? String(process.pid) : '';
  if (kind === 'process') {
    return pid ? `Process ${name} (pid ${pid})` : `Process ${name}`;
  }
  if (kind === 'network') {
    const src = source.src_endpoint as { ip?: string; port?: number | string } | undefined;
    const dst = source.dst_endpoint as { ip?: string; port?: number | string } | undefined;
    const conn = source.connection_info as { protocol_name?: string } | undefined;
    const proto = String(conn?.protocol_name || 'tcp');
    const state = unmapped.state != null ? String(unmapped.state) : '';
    const left = endpointLabel(src) || 'local';
    const right = endpointLabel(dst) || 'remote';
    const owner = pid ? ` pid ${pid}` : '';
    const statePart = state ? ` ${state}` : '';
    return `Network ${proto} ${left} → ${right}${statePart}${owner}`;
  }
  if (kind === 'module') {
    const mod = (source.module as {
      name?: string;
      base_address?: string;
      file?: { path?: string; size?: number | string };
    }) || {};
    const path = String(mod.file?.path || mod.name || 'module');
    const base = mod.base_address ? ` @ ${mod.base_address}` : '';
    const owner = pid ? ` (pid ${pid})` : '';
    return `Module ${path}${base}${owner}`;
  }
  if (kind === 'suspicious') {
    const finding = (source.finding_info as {
      title?: string;
      analytic?: { name?: string };
    }) || {};
    const sign =
      unmapped.sign_type != null
        ? String(unmapped.sign_type)
        : String(finding.analytic?.name || 'sign');
    const title = finding.title ? String(finding.title) : sign;
    const va =
      unmapped.virtual_address != null ? ` @ ${String(unmapped.virtual_address)}` : '';
    const owner = pid ? ` (pid ${pid})` : '';
    return `Suspicious ${sign}: ${title}${va}${owner}`;
  }
  return `${kind} ${name}`;
}

export const memoryFormatter: DetailFormatter = {
  icon: React.createElement(MemoryStick, { className: 'h-4 w-4 text-cyan-600' }),
  formatSummary: memorySummary,
  format: (source) => {
    const summary = memorySummary(source);
    const process = processBlock(source);
    const cmdline = String(process.cmd_line ?? process.command_line ?? '').trim();
    const unmapped = getUnmappedFields(source);
    const kind = String(source.kind || unmapped.kind || 'process');
    const detail =
      kind === 'process'
        ? cmdline
        : kind === 'network'
          ? String(unmapped.state || '')
          : kind === 'module'
            ? String(
                (source.module as { file?: { path?: string } } | undefined)?.file
                  ?.path || ''
              )
            : kind === 'suspicious'
              ? String(unmapped.detail || unmapped.sign_type || '')
              : '';
    return React.createElement(
      'div',
      { className: 'flex flex-col gap-1' },
      React.createElement(
        'div',
        { className: 'flex items-center gap-2' },
        React.createElement(MemoryStick, { className: 'h-4 w-4 text-cyan-600' }),
        React.createElement('span', { className: 'font-medium break-all' }, summary)
      ),
      detail
        ? React.createElement(
            'span',
            { className: 'text-xs text-gray-600 font-mono break-all' },
            detail
          )
        : null
    );
  },
};
