'use client';

import * as React from 'react';
import Link from 'next/link';
import { Loader2 } from 'lucide-react';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  listDetectionSignals,
  type DetectionSignalSummary,
} from '@/lib/detection-api';
import {
  formatSignalEntities,
  severityBadgeVariant,
} from '@/lib/detection-findings-ui';
import { orgSearchDocumentHref } from '@/lib/org-search-href';
import { shortCitationId } from '@/forensics-ai/lib/investigation-assistant-citations';

function formatTimestamp(ts: string | number | undefined): string {
  if (ts === undefined || ts === null || ts === '') return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toISOString().replace('T', ' ').slice(0, 19);
}

export function DetectionHostSignalsDrawer({
  orgId,
  systemName,
  open,
  onOpenChange,
}: {
  orgId: string;
  systemName: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [signals, setSignals] = React.useState<DetectionSignalSummary[]>([]);
  const [total, setTotal] = React.useState(0);
  const [page, setPage] = React.useState(1);
  const [pageSize] = React.useState(25);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const fetchSignals = React.useCallback(async () => {
    if (!orgId || !systemName || !open) return;
    setLoading(true);
    setError(null);
    try {
      const data = await listDetectionSignals(orgId, {
        system_name: systemName,
        page,
        page_size: pageSize,
        sort: '-time',
      });
      setSignals(data.signals ?? []);
      setTotal(data.total ?? 0);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load signals');
      setSignals([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  }, [orgId, systemName, open, page, pageSize]);

  React.useEffect(() => {
    if (open) {
      void fetchSignals();
    }
  }, [fetchSignals, open]);

  React.useEffect(() => {
    if (open) setPage(1);
  }, [systemName, open]);

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        className="w-full sm:max-w-lg md:max-w-xl flex flex-col p-0 gap-0"
        data-testid="host-signals-drawer"
      >
        <SheetHeader className="px-6 pt-6 pb-4 border-b border-border shrink-0">
          <SheetTitle className="text-left">Raw detection signals</SheetTitle>
          <SheetDescription className="text-left">
            Signal-tier rule hits for host{' '}
            <span className="font-mono text-foreground">{systemName}</span>. These are not shown
            in the default findings list unless you enable this view.
          </SheetDescription>
        </SheetHeader>
        <ScrollArea className="flex-1 px-6 py-4">
          {loading ? (
            <div className="flex justify-center py-12">
              <Loader2 className="h-8 w-8 animate-spin text-primary" />
            </div>
          ) : error ? (
            <p className="text-sm text-destructive">{error}</p>
          ) : signals.length === 0 ? (
            <p className="text-sm text-muted-foreground">No raw signals for this host.</p>
          ) : (
            <ul className="flex flex-col gap-3">
              {signals.map((signal) => {
                const searchHref = orgSearchDocumentHref(orgId, {
                  docId: signal.source_doc_id,
                  index: signal.source_index || undefined,
                });
                const level = signal.rule_level || 'medium';
                return (
                  <li
                    key={signal.id}
                    className="rounded-md border border-border p-3 flex flex-col gap-1.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-sm font-medium line-clamp-2">
                        {signal.rule_title || signal.rule_id}
                      </p>
                      <Badge variant={severityBadgeVariant(level)} className="capitalize shrink-0">
                        {level}
                      </Badge>
                    </div>
                    <p className="text-xs font-mono text-muted-foreground">
                      {formatTimestamp(signal.time)} · {signal.source_index || '—'}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {formatSignalEntities(signal.entities)}
                    </p>
                    {searchHref ? (
                      <Link
                        href={searchHref}
                        className="text-xs text-primary underline-offset-4 hover:underline font-mono"
                      >
                        {signal.source_index}/{shortCitationId(signal.source_doc_id)}
                      </Link>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </ScrollArea>
        {total > pageSize && !loading && !error ? (
          <div className="flex items-center justify-between border-t border-border px-6 py-3 shrink-0">
            <p className="text-xs text-muted-foreground">
              Page {page} of {totalPages} · {total.toLocaleString()} signals
            </p>
            <div className="flex gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              >
                Next
              </Button>
            </div>
          </div>
        ) : null}
      </SheetContent>
    </Sheet>
  );
}