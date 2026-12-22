import React from 'react';
import { Bookmark } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { DetailFormatter, getUnmappedFields, type ArtifactSource } from './types';

export function jumplistSummary(source: ArtifactSource): string {
  const unmapped = getUnmappedFields(source);
  const file = source.file as Record<string, unknown> | undefined;
  const target = String(
    unmapped.destlist_path || unmapped.local_base_path || file?.path || file?.name || 'Jump List entry'
  );
  const app = String(unmapped.app_name || unmapped.app_id || '').trim();
  return app ? `${app} → ${target}` : target;
}

export const jumplistFormatter: DetailFormatter = {
  icon: <Bookmark className="h-4 w-4 text-amber-400" />,
  formatSummary: jumplistSummary,
  format: (source) => {
    const unmapped = getUnmappedFields(source);
    const file = source.file as Record<string, unknown> | undefined;
    const actor = source.actor as { user?: { name?: string } } | undefined;

    const target = String(
      unmapped.destlist_path || unmapped.local_base_path || file?.path || file?.name || '—'
    );
    const app = String(unmapped.app_name || unmapped.app_id || '').trim();
    const jlType = String(unmapped.jumplist_type || '').trim();
    const pinned = unmapped.pinned === true;
    const accessCount = unmapped.access_count;
    const user = String(actor?.user?.name || '').trim();

    return (
      <div className="flex flex-col gap-1 min-w-0">
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          {jlType ? (
            <Badge
              variant="outline"
              className="h-5 px-1.5 text-[10px] capitalize border-amber-500/35 bg-amber-500/15 text-amber-300 shrink-0"
            >
              {jlType}
            </Badge>
          ) : null}
          {pinned ? (
            <Badge
              variant="outline"
              className="h-5 px-1.5 text-[10px] border-violet-500/35 bg-violet-500/15 text-violet-300 shrink-0"
            >
              Pinned
            </Badge>
          ) : null}
          {accessCount != null ? (
            <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px] text-muted-foreground shrink-0">
              ×{String(accessCount)}
            </Badge>
          ) : null}
          <span className="font-mono text-xs text-foreground break-all">{target}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
          {app ? <span className="font-mono truncate max-w-[200px]">App: {app}</span> : null}
          {user ? <span>User: {user}</span> : null}
        </div>
      </div>
    );
  },
};
