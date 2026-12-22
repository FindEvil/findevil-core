import React from 'react';
import { Laptop } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { DetailFormatter, getUnmappedFields, type ArtifactSource } from './types';

export function shimcacheSummary(source: ArtifactSource): string {
  const unmapped = getUnmappedFields(source);
  const file = source.file as Record<string, unknown> | undefined;
  const path = String(file?.path || source.path || file?.name || 'ShimCache entry');
  const pos = unmapped.position ?? source.position;
  return pos != null ? `[#${pos}] ${path}` : path;
}

export const shimcacheFormatter: DetailFormatter = {
  icon: <Laptop className="h-4 w-4 text-pink-400" />,
  formatSummary: shimcacheSummary,
  format: (source) => {
    const unmapped = getUnmappedFields(source);
    const file = source.file as Record<string, unknown> | undefined;
    const path = String(file?.path || source.path || file?.name || '—');
    const pos = unmapped.position ?? source.position;
    const isCurrent =
      unmapped.is_current_control_set === true || source.is_current_control_set === true;
    const executed = unmapped.executed ?? source.executed;
    const controlSet = String(unmapped.control_set ?? source.control_set ?? '').trim();

    return (
      <div className="flex flex-col gap-1 min-w-0">
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          {pos != null ? (
            <Badge
              variant="outline"
              className="h-5 px-1.5 font-mono text-[10px] border-pink-500/35 bg-pink-500/15 text-pink-300 shrink-0"
            >
              #{String(pos)}
            </Badge>
          ) : null}
          {isCurrent ? (
            <Badge
              variant="outline"
              className="h-5 px-1.5 text-[10px] border-emerald-500/35 bg-emerald-500/15 text-emerald-300 shrink-0"
            >
              Current
            </Badge>
          ) : null}
          {executed === true ? (
            <Badge
              variant="outline"
              className="h-5 px-1.5 text-[10px] border-amber-500/35 bg-amber-500/15 text-amber-300 shrink-0"
            >
              Executed
            </Badge>
          ) : null}
          <span className="font-mono text-xs text-foreground break-all">{path}</span>
        </div>
        {controlSet ? (
          <span className="text-[11px] text-muted-foreground">{controlSet}</span>
        ) : null}
      </div>
    );
  },
};
