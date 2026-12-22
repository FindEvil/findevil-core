'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { ShieldAlert, ChevronRight } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import { cn } from '@/lib/utils';
import {
  listDetectionFindings,
  type DetectionFindingSummary,
} from '@/lib/detection-api';
import { CorrelatedFindingBadge } from '@/components/detection/CorrelatedFindingBadge';

function formatTimestamp(ts: string | number | undefined): string {
  if (ts === undefined || ts === null || ts === '') return '';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toISOString().replace('T', ' ').slice(0, 19);
}

function getSeverityBadgeClasses(level?: string | null): string {
  switch ((level ?? '').trim().toLowerCase()) {
    case 'critical':
      return 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30';
    case 'high':
      return 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30';
    case 'medium':
      return 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30';
    case 'low':
      return 'bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/30';
    default:
      return 'bg-muted/60 text-muted-foreground border-border';
  }
}

export interface CaseOverviewDetectionFindingsCardProps {
  caseName: string;
  caseId: string;
  previewLimit?: number;
  onSummaryChange?: (summary: { total: number; loading: boolean }) => void;
}

export function CaseOverviewDetectionFindingsCard({
  caseId,
  previewLimit = 20,
  onSummaryChange,
}: CaseOverviewDetectionFindingsCardProps) {
  const [findings, setFindings] = useState<DetectionFindingSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const onSummaryChangeRef = useRef(onSummaryChange);
  onSummaryChangeRef.current = onSummaryChange;

  useEffect(() => {
    onSummaryChangeRef.current?.({ total, loading });
  }, [total, loading]);

  const fetchData = useCallback(async () => {
    if (!caseId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await listDetectionFindings(caseId, {
        page_size: previewLimit,
        sort: '-time',
        severity_id_min: 1,
      });
      const list = data.findings ?? [];
      setFindings(list);
      setTotal(data.total ?? list.length);
    } catch (e) {
      setError(
        e instanceof Error ? e.message : 'Failed to load detection findings'
      );
    } finally {
      setLoading(false);
    }
  }, [caseId, previewLimit]);

  useEffect(() => {
    void fetchData();
  }, [fetchData]);

  return (
    <section className="overflow-hidden rounded-xl border border-border bg-card">
      <div className="flex items-center justify-between border-b border-border px-4 py-3">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-primary" />
          <h2 className="text-sm font-semibold text-foreground">
            Detection Findings
          </h2>
          {!loading && !error && (
            <Badge
              variant="outline"
              className="h-5 border-border bg-muted/60 px-1.5 text-xs font-medium tabular-nums text-foreground/85"
            >
              {total}
            </Badge>
          )}
        </div>
        <Button
          asChild
          variant="ghost"
          size="sm"
          className="h-7 gap-1 text-xs text-muted-foreground hover:text-foreground"
        >
          <Link href={`/organization/${caseId}/detections`}>
            View all
            <ChevronRight className="h-3.5 w-3.5" />
          </Link>
        </Button>
      </div>

      {loading ? (
        <div className="space-y-2.5 p-4">
          {[1, 2, 3, 4].map((i) => (
            <Skeleton key={i} className="h-12 w-full rounded-md" />
          ))}
        </div>
      ) : error ? (
        <div className="p-4">
          <p className="text-sm text-destructive">{error}</p>
          <Button
            variant="outline"
            size="sm"
            className="mt-2.5 h-8 text-xs"
            onClick={() => void fetchData()}
          >
            Retry
          </Button>
        </div>
      ) : findings.length === 0 ? (
        <div className="px-4 py-8 text-center">
          <p className="text-sm font-medium text-foreground">
            No detection findings yet
          </p>
          <p className="mt-1 text-xs text-muted-foreground">
            Upload EVTX evidence for Sigma autorun, or sync SentinelOne threats and alerts into findings.
          </p>
        </div>
      ) : (
        <ul className="max-h-[340px] divide-y divide-border overflow-y-auto">
          {findings.map((finding) => (
            <li key={finding.id}>
              <Link
                href={`/organization/${caseId}/detections?finding=${encodeURIComponent(finding.id)}`}
                className="block px-4 py-3 transition-colors hover:bg-accent/40"
              >
                <div className="flex items-center justify-between gap-2.5">
                  <div className="flex min-w-0 flex-1 items-center gap-2">
                    <Badge
                      variant="outline"
                      className={cn(
                        'shrink-0 whitespace-nowrap capitalize font-medium',
                        getSeverityBadgeClasses(finding.level)
                      )}
                    >
                      {finding.level || 'info'}
                    </Badge>
                    <CorrelatedFindingBadge finding={finding} className="hidden sm:inline-flex" />
                    <span className="min-w-0 flex-1 truncate text-sm font-medium text-foreground">
                      {finding.rule_title}
                    </span>
                  </div>
                  <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                    {formatTimestamp(finding.time)}
                  </span>
                </div>

                <div className="mt-1.5 flex items-center justify-between gap-2">
                  <p className="min-w-0 flex-1 truncate text-xs text-muted-foreground">
                    {finding.computer || 'Unknown host'}
                    {finding.event_id ? ` · Event ${finding.event_id}` : ''}
                    {finding.record_id ? ` · Record ${finding.record_id}` : ''}
                  </p>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {finding.channel && (
                      <Badge
                        variant="outline"
                        className="inline-block max-w-[220px] truncate whitespace-nowrap border-border bg-muted/50 align-middle font-normal text-muted-foreground"
                        title={finding.channel}
                      >
                        {finding.channel}
                      </Badge>
                    )}
                    {finding.system_name &&
                      finding.system_name !== finding.computer && (
                        <Badge
                          variant="outline"
                          className="inline-block max-w-[180px] truncate whitespace-nowrap border-border bg-background/50 align-middle font-normal text-muted-foreground"
                          title={finding.system_name}
                        >
                          {finding.system_name}
                        </Badge>
                      )}
                  </div>
                </div>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
