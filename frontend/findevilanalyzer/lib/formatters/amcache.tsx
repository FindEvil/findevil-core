import React from 'react';
import { HardDrive } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { DetailFormatter, getUnmappedFields, type ArtifactSource } from './types';

function extractSha1(fileObj: Record<string, unknown> | undefined): string {
  const hashes = fileObj?.hashes;
  if (!Array.isArray(hashes)) return '';
  for (const h of hashes) {
    if (h && typeof h === 'object') {
      const rec = h as Record<string, unknown>;
      const algo = String(rec.algorithm ?? '').toUpperCase().replace(/-/g, '');
      if (algo === 'SHA1' || rec.algorithm_id === 2) {
        return String(rec.value ?? '').trim();
      }
    }
  }
  return '';
}

export function amcacheSummary(source: ArtifactSource): string {
  const cls = Number(source.class_uid ?? 0);
  const pkg = source.package as Record<string, unknown> | undefined;
  if (cls === 5020 || pkg?.name) {
    const name = String(pkg?.name ?? 'Installed app').trim();
    const version = String(pkg?.version ?? '').trim();
    return version ? `${name} (${version})` : name;
  }
  const file = source.file as Record<string, unknown> | undefined;
  return String(file?.path || file?.name || 'Amcache entry');
}

export const amcacheFormatter: DetailFormatter = {
  icon: <HardDrive className="h-4 w-4 text-indigo-400" />,
  formatSummary: amcacheSummary,
  format: (source) => {
    const unmapped = getUnmappedFields(source);
    const cls = Number(source.class_uid ?? 0);
    const pkg = source.package as Record<string, unknown> | undefined;
    const file = source.file as Record<string, unknown> | undefined;

    if (cls === 5020 || (pkg && pkg.name)) {
      const name = String(pkg?.name ?? 'Installed application');
      const version = String(pkg?.version ?? '').trim();
      const vendor = String(pkg?.vendor_name ?? '').trim();
      return (
        <div className="flex flex-col gap-1 min-w-0">
          <div className="flex flex-wrap items-center gap-1.5 min-w-0">
            <Badge
              variant="outline"
              className="h-5 px-1.5 text-[10px] border-indigo-500/35 bg-indigo-500/15 text-indigo-300 shrink-0"
            >
              Installed App
            </Badge>
            <span className="font-medium text-xs text-foreground break-words">{name}</span>
            {version ? (
              <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px] text-muted-foreground">
                v{version}
              </Badge>
            ) : null}
          </div>
          {vendor ? <span className="text-[11px] text-muted-foreground truncate">{vendor}</span> : null}
        </div>
      );
    }

    const filePath = String(file?.path || file?.name || '');
    const sha1 = extractSha1(file);
    const publisher = String(file?.company_name ?? unmapped.publisher ?? '').trim();
    const isOs = unmapped.is_os_component === true;
    const hasOsFlag = typeof unmapped.is_os_component === 'boolean';

    return (
      <div className="flex flex-col gap-1 min-w-0">
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          {hasOsFlag ? (
            <Badge
              variant="outline"
              className={
                isOs
                  ? 'h-5 px-1.5 text-[10px] border-slate-500/35 bg-slate-500/15 text-slate-300 shrink-0'
                  : 'h-5 px-1.5 text-[10px] border-amber-500/35 bg-amber-500/15 text-amber-300 shrink-0'
              }
            >
              {isOs ? 'OS Component' : '3rd-Party'}
            </Badge>
          ) : null}
          <span className="font-mono text-xs text-foreground break-all">{filePath || '—'}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
          {sha1 ? (
            <span className="font-mono" title={sha1}>
              SHA-1: {sha1.slice(0, 12)}…
            </span>
          ) : null}
          {publisher ? <span className="truncate">{publisher}</span> : null}
        </div>
      </div>
    );
  },
};
