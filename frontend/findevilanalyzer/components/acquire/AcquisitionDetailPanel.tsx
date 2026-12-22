"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowLeft, ChevronRight, Loader2 } from "lucide-react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import { apiFetch } from "@/lib/api-client";
import { AcquisitionCancelButton } from "./AcquisitionCancelButton";
import { AcquisitionIdBadge } from "./AcquisitionIdBadge";
import { ArtifactParseCard } from "./ArtifactParseCard";
import { ParseOutcomeBar } from "./ParseOutcomeBar";
import {
  groupArtifactsByParseType,
  shouldShowParsePending,
} from "./artifact-parse-groups";
import {
  formatParseBytes,
  formatParseDuration,
  formatParseRecords,
  formatTypeHeader,
} from "./parse-kpi-format";
import {
  acquireSourceLabel,
  acquisitionStatusClass,
  acquisitionStatusDetail,
  artifactProgressPercent,
  isParsePipelinePending,
  edrCollectionProgressLine,
  jobNeedsPolling,
  jobStatusLabel,
  parseStatusLabel,
  providerDisplayName,
} from "./types";
import type {
  AcquisitionArtifactResult,
  AcquisitionJobResult,
} from "./types";

interface AcquisitionDetailPanelProps {
  systemId: number;
  jobId: number;
  onBack: () => void;
}

function processedFileDisplayName(filePath: string, fileName: string): string {
  const normalized = filePath.replace(/\\/g, "/");
  const parts = normalized.split("/").filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[parts.length - 2]}/${parts[parts.length - 1]}`;
  }
  return fileName;
}

function ArtifactBlock({
  artifact,
  job,
}: {
  artifact: AcquisitionArtifactResult;
  job: AcquisitionJobResult;
}) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium">{artifact.label}</span>
        <Badge variant="outline" className="text-xs">
          {artifact.status}
        </Badge>
        {artifact.parse_status && artifact.parse_status !== "not_applicable" ? (
          <Badge variant="secondary" className="text-xs">
            Parse: {parseStatusLabel(artifact.parse_status)}
          </Badge>
        ) : null}
      </div>
      {artifact.remote_path ? (
        <p className="text-xs text-muted-foreground font-mono break-all">
          {artifact.remote_path}
        </p>
      ) : null}
      {artifact.status === "skipped" && artifact.error ? (
        <p className="text-xs text-muted-foreground">{artifact.error}</p>
      ) : null}
      {artifact.processed_files && artifact.processed_files.length > 0 ? (
        <div className="flex flex-col gap-2">
          {artifact.processed_files.map((pf) => (
            <ArtifactParseCard
              key={pf.id}
              fileName={processedFileDisplayName(pf.file_path, pf.file_name)}
              parserName={pf.parser_name}
              status={pf.status}
              recordsProcessed={pf.records_processed}
              failedRecords={pf.failed_records}
              sizeBytes={pf.size_bytes}
              durationMs={pf.duration_ms}
              startedAt={pf.started_at}
              completedAt={pf.completed_at}
              errorMessage={pf.error_message}
              memoryQueuePosition={pf.memory_queue_position ?? null}
            />
          ))}
        </div>
      ) : shouldShowParsePending(artifact, job) ? (
        <p className="text-xs text-muted-foreground">Parse pending…</p>
      ) : artifact.parse_status === "not_applicable" ? (
        <p className="text-xs text-muted-foreground">No parse results for this file.</p>
      ) : (
        <ArtifactParseCard
          fileName={artifact.label}
          status={artifact.parse_status || "pending"}
          recordsProcessed={artifact.records_indexed ?? 0}
          failedRecords={artifact.records_failed ?? 0}
          sizeBytes={artifact.size_bytes}
          durationMs={artifact.duration_ms}
          errorMessage={artifact.error}
        />
      )}
    </div>
  );
}

export function AcquisitionDetailPanel({
  systemId,
  jobId,
  onBack,
}: AcquisitionDetailPanelProps) {
  const [job, setJob] = useState<AcquisitionJobResult | null>(null);
  const [loading, setLoading] = useState(true);

  const fetchJob = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const res = await apiFetch(
          `/api/systems/${systemId}/acquisition-jobs/${jobId}/`,
          { signal }
        );
        if (signal?.aborted) return;
        if (res.ok) {
          const data = (await res.json()) as AcquisitionJobResult;
          if (!signal?.aborted) {
            setJob(data);
          }
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [systemId, jobId]
  );

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    void fetchJob(controller.signal);
    return () => controller.abort();
  }, [fetchJob]);

  const shouldPoll = Boolean(job && jobNeedsPolling(job));

  useEffect(() => {
    if (!shouldPoll) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const controller = new AbortController();

    const scheduleNext = () => {
      if (cancelled) return;
      timer = setTimeout(async () => {
        if (cancelled) return;
        await fetchJob(controller.signal);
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
  }, [shouldPoll, fetchJob]);

  const jobArtifacts = job?.artifacts;
  const jobParseByType = job?.parse_by_type;
  const { groups, leftovers } = useMemo(
    () => groupArtifactsByParseType(jobArtifacts || [], jobParseByType || []),
    [jobArtifacts, jobParseByType]
  );

  if (loading && !job) {
    return (
      <div className="flex flex-col h-full min-h-0">
        <div className="p-6 pt-12 border-b border-border">
          <Button variant="ghost" size="sm" className="-ml-2 mb-2" onClick={onBack}>
            <ArrowLeft className="h-4 w-4 mr-2" />
            Back
          </Button>
        </div>
        <div className="flex items-center gap-2 text-muted-foreground p-6">
          <Loader2 className="h-4 w-4 animate-spin" /> Loading acquisition…
        </div>
      </div>
    );
  }

  if (!job) {
    return (
      <div className="flex flex-col h-full min-h-0 p-6 pt-12">
        <Button variant="ghost" size="sm" className="-ml-2 mb-4 w-fit" onClick={onBack}>
          <ArrowLeft className="h-4 w-4 mr-2" />
          Back
        </Button>
        <p className="text-sm text-muted-foreground">Acquisition not found.</p>
      </div>
    );
  }

  const summary = job.summary || {};
  const jobLabel =
    job.source === "offline"
      ? job.offline_upload_label || "Offline collection upload"
      : job.profile_id || "EDR acquisition";
  const acquisitionPct = artifactProgressPercent(job);
  const artifacts = job.artifacts || [];
  const showParseKpis =
    job.parse_status != null && job.parse_status !== "not_applicable" && job.parse_summary;
  const parseSummary = job.parse_summary;
  const spanMs = parseSummary?.duration_ms ?? null;
  const workMs = parseSummary?.work_duration_ms ?? null;
  const showParseWork =
    spanMs != null && workMs != null && Math.abs(workMs - spanMs) > 1000;

  return (
    <div className="flex flex-col h-full min-h-0">
      <div className="p-6 pt-12 pb-4 border-b border-border text-left shrink-0">
        <Button variant="ghost" size="sm" className="-ml-2 mb-3" onClick={onBack}>
          <ArrowLeft className="h-4 w-4 mr-2" />
          Back
        </Button>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline">{jobStatusLabel(job.status)}</Badge>
          {job.acquisition_display_id ? (
            <AcquisitionIdBadge
              displayId={job.acquisition_display_id}
              className="font-mono text-xs"
            />
          ) : null}
          <h2 className="text-lg font-semibold truncate">{jobLabel}</h2>
          <span className="text-xs text-muted-foreground">{acquireSourceLabel(job.source)}</span>
          {job.provider ? (
            <Badge variant="secondary" className="text-xs">
              {job.provider_label || providerDisplayName(job.provider)}
            </Badge>
          ) : null}
        </div>
        <p className="text-sm text-muted-foreground mt-1">
          {new Date(job.created_at).toLocaleString()}
          {job.initiated_by_display ? ` · ${job.initiated_by_display}` : ""}
          {job.storage_folder ? ` · ${job.storage_folder}` : ""}
        </p>
      </div>

      <div className="py-4 px-6 overflow-y-auto flex-1 min-h-0 flex flex-col gap-6">
        {job.error ? <p className="text-sm text-destructive">{job.error}</p> : null}
        <p className="text-sm text-muted-foreground">{edrCollectionProgressLine(job)}</p>
        {job.can_cancel ? (
          <AcquisitionCancelButton
            systemId={systemId}
            job={job}
            onCancelled={() => void fetchJob()}
          />
        ) : null}
        {summary.collection_notice || job.plan?.notice ? (
          <Alert className="bg-muted/40">
            <AlertDescription>
              {summary.collection_notice || job.plan?.notice}
            </AlertDescription>
          </Alert>
        ) : null}

        <div className="rounded-lg border p-4 flex flex-col gap-3">
          <h3 className="text-sm font-medium">Acquisition stats</h3>
          <div className="grid grid-cols-2 gap-3 text-sm">
            <div>
              <span className="text-muted-foreground block">Artifacts collected</span>
              <span className="font-medium">
                {summary.succeeded ?? 0}/{summary.total ?? 0} succeeded
              </span>
            </div>
            <div>
              <span className="text-muted-foreground block">Acquisition status</span>
              <span className={acquisitionStatusClass(job)}>
                {acquisitionStatusDetail(job)}
              </span>
            </div>
            {showParseKpis ? (
              <>
                <div>
                  <span className="text-muted-foreground block">Data parsed</span>
                  <span className="font-medium">
                    {formatParseBytes(parseSummary?.size_bytes)}
                  </span>
                </div>
                <div>
                  <span className="text-muted-foreground block">Parse time</span>
                  <span className="font-medium">{formatParseDuration(spanMs)}</span>
                  {showParseWork ? (
                    <span className="block text-xs text-muted-foreground">
                      {formatParseDuration(workMs)} parse work
                    </span>
                  ) : null}
                </div>
                <div>
                  <span className="text-muted-foreground block">Records indexed</span>
                  <span className="font-medium">
                    {formatParseRecords(parseSummary?.records_indexed ?? 0)}
                  </span>
                </div>
              </>
            ) : null}
            {job.storage_folder ? (
              <div className="col-span-2">
                <span className="text-muted-foreground block">Storage folder</span>
                <span className="font-mono text-xs break-all">{job.storage_folder}</span>
              </div>
            ) : null}
          </div>
          <ParseOutcomeBar
            parseStatus={job.parse_status}
            parseProgressPercent={job.parse_progress_percent}
            summary={job.parse_summary}
            pendingParse={isParsePipelinePending(job)}
          />
          {(job.status === "queued" || job.status === "running") && (
            <div className="flex items-center gap-2">
              <Progress value={acquisitionPct} className="h-1.5 flex-1" />
              <span className="text-xs text-muted-foreground whitespace-nowrap">
                Acquiring {acquisitionPct}%
              </span>
            </div>
          )}
        </div>

        <div>
          <h3 className="font-semibold mb-3">Artifact parsing</h3>
          {artifacts.length === 0 ? (
            <p className="text-sm text-muted-foreground">No artifacts in this acquisition.</p>
          ) : (
            <div className="flex flex-col gap-4">
              {groups.map(({ type, artifacts: typeArtifacts }) => (
                <Collapsible key={type.file_type}>
                  <CollapsibleTrigger className="flex items-center gap-2 w-full">
                    <ChevronRight className="h-4 w-4 transition-transform duration-200 data-[state=open]:rotate-90" />
                    <h4 className="font-medium text-sm text-muted-foreground">
                      {formatTypeHeader({
                        displayName: type.display_name,
                        sizeBytes: type.size_bytes,
                        durationMs: type.duration_ms,
                        recordsIndexed: type.records_indexed,
                      })}
                      {typeArtifacts.length > 0
                        ? ` (${typeArtifacts.length})`
                        : ""}
                    </h4>
                  </CollapsibleTrigger>
                  <CollapsibleContent>
                    <div className="flex flex-col gap-4 pl-4 border-l mt-2">
                      {typeArtifacts.map((artifact) => (
                        <ArtifactBlock key={artifact.id} artifact={artifact} job={job} />
                      ))}
                    </div>
                  </CollapsibleContent>
                </Collapsible>
              ))}
              {leftovers.length > 0 ? (
                <div className="flex flex-col gap-4">
                  {leftovers.map((artifact) => (
                    <ArtifactBlock key={artifact.id} artifact={artifact} job={job} />
                  ))}
                </div>
              ) : null}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
