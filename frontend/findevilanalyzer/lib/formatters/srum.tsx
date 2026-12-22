import React from 'react';
import { Activity } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { DetailFormatter, getUnmappedFields, type ArtifactSource } from './types';

function formatBytes(value: unknown): string {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

const TABLE_LABELS: Record<string, string> = {
  app_resource_usage: 'App Resource',
  network_data_usage: 'Network Data',
  network_connectivity: 'Connectivity',
  energy_usage: 'Energy',
  application_timeline: 'App Timeline',
};

function getSrum(source: ArtifactSource): Record<string, unknown> {
  const unmapped = getUnmappedFields(source);
  const srum = unmapped.srum;
  return srum && typeof srum === 'object' ? (srum as Record<string, unknown>) : unmapped;
}

export function srumSummary(source: ArtifactSource): string {
  const srum = getSrum(source);
  const proc = source.process as Record<string, unknown> | undefined;
  const app = String(proc?.name || srum.app_name || 'SRUM record');
  const table = String(srum.srum_table ?? '').trim();
  const label = TABLE_LABELS[table] ?? table;
  return label ? `${label}: ${app}` : app;
}

export const srumFormatter: DetailFormatter = {
  icon: <Activity className="h-4 w-4 text-amber-400" />,
  formatSummary: srumSummary,
  format: (source) => {
    const srum = getSrum(source);
    const proc = source.process as Record<string, unknown> | undefined;
    const procFile = proc?.file as Record<string, unknown> | undefined;
    const actor = source.actor as { user?: { uid?: string } } | undefined;

    const app = String(procFile?.path || proc?.name || srum.app_name || '—');
    const tableKey = String(srum.srum_table ?? '').trim();
    const tableLabel = TABLE_LABELS[tableKey] ?? (tableKey || 'SRUM');
    const userSid = String(actor?.user?.uid || srum.user_sid || '').trim();

    const bytesSent = Number(srum.bytes_sent ?? 0);
    const bytesRecvd = Number(srum.bytes_recvd ?? 0);
    const fgRead = Number(srum.foreground_bytes_read ?? 0);
    const fgWrite = Number(srum.foreground_bytes_written ?? 0);
    const bgRead = Number(srum.background_bytes_read ?? 0);
    const bgWrite = Number(srum.background_bytes_written ?? 0);
    const totalRead = fgRead + bgRead;
    const totalWrite = fgWrite + bgWrite;

    return (
      <div className="flex flex-col gap-1 min-w-0">
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          <Badge
            variant="outline"
            className="h-5 px-1.5 text-[10px] border-amber-500/35 bg-amber-500/15 text-amber-300 shrink-0"
          >
            {tableLabel}
          </Badge>
          <span className="font-mono text-xs text-foreground break-all">{app}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground tabular-nums">
          {bytesSent > 0 || bytesRecvd > 0 ? (
            <span>
              Sent {formatBytes(bytesSent)} · Recv {formatBytes(bytesRecvd)}
            </span>
          ) : null}
          {totalRead > 0 || totalWrite > 0 ? (
            <span>
              Read {formatBytes(totalRead)} · Write {formatBytes(totalWrite)}
            </span>
          ) : null}
          {userSid ? <span className="font-mono truncate max-w-[220px]">{userSid}</span> : null}
        </div>
      </div>
    );
  },
};
