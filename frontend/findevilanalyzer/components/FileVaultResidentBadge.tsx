'use client';

import Link from 'next/link';
import { HardDrive } from 'lucide-react';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';
import {
  orgFileVaultHref,
  type FileVaultResidentPresenceHit,
} from '@/lib/filevault-resident-presence';

type Props = {
  orgId: string | number;
  hit: FileVaultResidentPresenceHit;
  className?: string;
  /** Compact chip for table cells; default is slightly larger for detail panels. */
  size?: 'sm' | 'md';
};

export function FileVaultResidentBadge({
  orgId,
  hit,
  className,
  size = 'sm',
}: Props) {
  if (!hit?.available) return null;
  const href = orgFileVaultHref(orgId, {
    systemId: hit.system_id,
    fileId: hit.file_id,
  });
  return (
    <TooltipProvider delayDuration={200}>
      <Tooltip>
        <TooltipTrigger asChild>
          <Link
            href={href}
            className={cn(
              'inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 text-emerald-900 hover:bg-emerald-100 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-100 dark:hover:bg-emerald-900/50',
              size === 'sm' ? 'px-2 py-0.5 text-[11px]' : 'px-2.5 py-1 text-xs',
              className
            )}
            onClick={(e) => e.stopPropagation()}
          >
            <HardDrive className={size === 'sm' ? 'h-3 w-3' : 'h-3.5 w-3.5'} />
            <span>Resident data available</span>
          </Link>
        </TooltipTrigger>
        <TooltipContent side="top" className="max-w-xs">
          MFT resident stream is in FileVault
          {hit.filename ? ` (${hit.filename})` : ''}. Open to preview or download.
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
