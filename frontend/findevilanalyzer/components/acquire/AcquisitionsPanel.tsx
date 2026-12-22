"use client";

import { useCallback, useEffect, useState } from "react";
import { AcquisitionIdBadge } from "./AcquisitionIdBadge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ChevronDown, ChevronRight, Loader2, RefreshCw } from "lucide-react";
import { apiFetch } from "@/lib/api-client";
import {
  acquireSourceLabel,
  artifactProgressPercent,
  edrCollectionProgressLine,
  isParseInProgress,
  isParsePipelinePending,
  jobNeedsPolling,
  jobStatusLabel,
  providerDisplayName,
} from "./types";
import { AcquisitionCancelButton } from "./AcquisitionCancelButton";
import { ParseOutcomeBar } from "./ParseOutcomeBar";
import type { AcquisitionJobResult } from "./types";

export interface AcquisitionsPanelProps {
  systemId: number;
  onReacquire?: () => void;
  /** Sidebar: tappable cards that navigate to detail. Page: expandable rows or split pane selection. */
  mode?: "sidebar" | "page";
  compact?: boolean;
  limit?: number;
  onSelectJob?: (jobId: number) => void;
}

function artifactNotes(artifact: NonNullable<AcquisitionJobResult["artifacts"]>[number]): string {
  if (artifact.notes) return artifact.notes;
  return (
    artifact.error ||
    artifact.local_filename ||
    "—"
  );
}

function jobLabel(job: AcquisitionJobResult): string {
  return job.source === "offline"
    ? job.offline_upload_label || "Offline collection upload"
    : job.profile_id || "EDR acquisition";
}

function JobCardSummary({
  job,
  mode,
  onSelect,
  systemId,
  onJobUpdated,
}: {
  job: AcquisitionJobResult;
  mode: "sidebar" | "page";
  onSelect?: () => void;
  systemId: number;
  onJobUpdated?: () => void;
}) {
  const acquisitionPct = artifactProgressPercent(job);
  const showAcquisitionBar = job.status === "queued" || job.status === "running";
  const showParseOutcome =
    (job.parse_summary?.files_total ?? 0) > 0 ||
    isParseInProgress(job.parse_status, job.parse_progress_percent) ||
    isParsePipelinePending(job) ||
    (job.parse_summary?.records_indexed ?? 0) > 0;

  const inner = (
    <div className="min-w-0 flex-1">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{jobStatusLabel(job.status)}</Badge>
        {job.acquisition_display_id ? (
          <AcquisitionIdBadge displayId={job.acquisition_display_id} />
        ) : null}
        <span className="text-sm font-medium truncate">{jobLabel(job)}</span>
        <span className="text-xs text-muted-foreground">{acquireSourceLabel(job.source)}</span>
        {job.provider ? (
          <span className="text-xs text-muted-foreground">
            {job.provider_label || providerDisplayName(job.provider)}
          </span>
        ) : null}
      </div>
      <p className="text-sm mt-1 truncate">
        {new Date(job.created_at).toLocaleString()}
        {job.initiated_by_display ? ` · ${job.initiated_by_display}` : ""}
      </p>
      <p className="text-xs text-muted-foreground mt-0.5">{edrCollectionProgressLine(job)}</p>
      {job.can_cancel ? (
        <div className="mt-2" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
          <AcquisitionCancelButton
            systemId={systemId}
            job={job}
            onCancelled={onJobUpdated}
          />
        </div>
      ) : null}
      {showAcquisitionBar && (
        <div className="mt-2 flex items-center gap-2">
          <Progress value={acquisitionPct} className="h-1.5 flex-1" />
          <span className="text-xs text-muted-foreground whitespace-nowrap">{acquisitionPct}%</span>
        </div>
      )}
      {showParseOutcome ? (
        <div className="mt-2">
          <ParseOutcomeBar
            compact
            parseStatus={job.parse_status}
            parseProgressPercent={job.parse_progress_percent}
            summary={job.parse_summary}
            pendingParse={isParsePipelinePending(job)}
          />
        </div>
      ) : null}
    </div>
  );

  if (mode === "sidebar") {
    return (
      <button
        type="button"
        onClick={onSelect}
        className="flex w-full items-center justify-between gap-2 p-3 text-left hover:bg-muted/40 rounded-lg border"
      >
        {inner}
        <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" />
      </button>
    );
  }

  return inner;
}

export function AcquisitionsPanel({
  systemId,
  onReacquire,
  mode = "page",
  compact = false,
  limit,
  onSelectJob,
}: AcquisitionsPanelProps) {
  const [jobs, setJobs] = useState<AcquisitionJobResult[]>([]);
  const [loading, setLoading] = useState(true);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [detailCache, setDetailCache] = useState<Record<number, AcquisitionJobResult>>({});

  const fetchJobs = useCallback(
    async (signal?: AbortSignal): Promise<AcquisitionJobResult[] | null> => {
      try {
        const res = await apiFetch(`/api/systems/${systemId}/acquisition-jobs/`, {
          signal,
        });
        if (!res.ok || signal?.aborted) return null;
        const data = await res.json();
        if (signal?.aborted) return null;
        const list = Array.isArray(data.jobs) ? data.jobs : [];
        const sliced = limit ? list.slice(0, limit) : list;
        setJobs(sliced);
        return sliced;
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return null;
        }
        return null;
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [systemId, limit]
  );

  useEffect(() => {
    const controller = new AbortController();
    void fetchJobs(controller.signal);
    return () => controller.abort();
  }, [fetchJobs]);

  const shouldPoll = jobs.some(jobNeedsPolling);

  useEffect(() => {
    if (!shouldPoll) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const controller = new AbortController();

    const scheduleNext = () => {
      if (cancelled) return;
      timer = setTimeout(async () => {
        if (cancelled) return;
        await fetchJobs(controller.signal);
        if (!cancelled) {
          scheduleNext();
        }
      }, 4500);
    };

    scheduleNext();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      controller.abort();
    };
  }, [shouldPoll, fetchJobs]);

  const loadDetail = async (jobId: number) => {
    if (detailCache[jobId]) return;
    const res = await apiFetch(`/api/systems/${systemId}/acquisition-jobs/${jobId}/`);
    if (!res.ok) return;
    const data = (await res.json()) as AcquisitionJobResult;
    setDetailCache((prev) => ({ ...prev, [jobId]: data }));
  };

  const toggleExpand = async (jobId: number) => {
    if (expandedId === jobId) {
      setExpandedId(null);
      return;
    }
    setExpandedId(jobId);
    await loadDetail(jobId);
  };

  if (loading) {
    return (
      <div className="flex items-center gap-2 text-muted-foreground py-4">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading acquisitions…
      </div>
    );
  }

  if (!jobs.length) {
    return (
      <p className="text-sm text-muted-foreground py-4">
        No acquisitions yet. Use Acquire to collect from EDR or upload offline evidence.
      </p>
    );
  }

  return (
    <div className="space-y-3">
      {!compact && mode === "page" && (
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-medium">Acquisitions</h3>
          <div className="flex gap-2">
            {onReacquire && (
              <Button variant="outline" size="sm" onClick={onReacquire}>
                Acquire again
              </Button>
            )}
            <Button variant="ghost" size="sm" onClick={() => void fetchJobs()}>
              <RefreshCw className="h-4 w-4" />
            </Button>
          </div>
        </div>
      )}

      {jobs.map((job) => {
        if (mode === "sidebar" || (mode === "page" && onSelectJob)) {
          return (
            <JobCardSummary
              key={job.id}
              job={job}
              mode="sidebar"
              systemId={systemId}
              onSelect={() => onSelectJob?.(job.id)}
              onJobUpdated={() => void fetchJobs()}
            />
          );
        }

        const detail = detailCache[job.id];
        const isExpanded = expandedId === job.id;

        return (
          <Collapsible
            key={job.id}
            open={isExpanded}
            onOpenChange={() => void toggleExpand(job.id)}
          >
            <div className="rounded-lg border">
              <CollapsibleTrigger asChild>
                <button
                  type="button"
                  className="flex w-full items-center justify-between gap-2 p-3 text-left hover:bg-muted/40"
                >
                  <JobCardSummary
                    job={job}
                    mode="page"
                    systemId={systemId}
                    onJobUpdated={() => void fetchJobs()}
                  />
                  <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" />
                </button>
              </CollapsibleTrigger>
              <CollapsibleContent>
                <div className="border-t px-3 pb-3">
                  {job.error && (
                    <p className="text-xs text-destructive py-2">{job.error}</p>
                  )}
                  {detail?.artifacts && detail.artifacts.length > 0 ? (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Artifact</TableHead>
                          <TableHead>Status</TableHead>
                          <TableHead>Notes</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {detail.artifacts.map((artifact) => (
                          <TableRow key={artifact.id}>
                            <TableCell className="text-sm">{artifact.label}</TableCell>
                            <TableCell>
                              <Badge
                                variant={
                                  artifact.status === "success" ? "default" : "destructive"
                                }
                                className="text-xs"
                              >
                                {artifact.status}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-xs text-muted-foreground max-w-[200px] truncate">
                              {artifactNotes(artifact)}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  ) : (
                    <p className="text-xs text-muted-foreground py-2">
                      Expand to load artifact details…
                    </p>
                  )}
                </div>
              </CollapsibleContent>
            </div>
          </Collapsible>
        );
      })}
    </div>
  );
}

/** @deprecated Use AcquisitionsPanel */
export function AcquisitionHistoryPanel(props: AcquisitionsPanelProps) {
  return <AcquisitionsPanel {...props} />;
}
