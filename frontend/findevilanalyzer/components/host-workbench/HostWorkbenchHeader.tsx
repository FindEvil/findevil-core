"use client";

import * as React from "react";
import Link from "next/link";
import {
  ArrowLeft,
  Download,
  Loader2,
  Monitor,
  Play,
  Search,
  ShieldCheck,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { latestEsqlPackRun, startEsqlPackRun } from "@/lib/detection-editor";
import {
  getDetectionRun,
  listDetectionRuns,
  type DetectionRunSummary,
} from "@/lib/detection-api";
import { fetchCurrentUserShared } from "@/lib/shared-api-cache";
import { buildHostSearchHref, type WorkbenchSystem } from "./types";

interface HostWorkbenchHeaderProps {
  orgId: string;
  systemId: number;
  system: WorkbenchSystem;
  esSystemName: string;
  onOpenAcquire: () => void;
}

export function HostWorkbenchHeader({
  orgId,
  systemId,
  system,
  esSystemName,
  onOpenAcquire,
}: HostWorkbenchHeaderProps) {
  const [isStaff, setIsStaff] = React.useState(false);
  const [run, setRun] = React.useState<DetectionRunSummary | null>(null);
  const [starting, setStarting] = React.useState(false);
  const [runError, setRunError] = React.useState<string | null>(null);
  const trackedRunId = React.useRef<number | null>(null);

  const loadRuns = React.useCallback(async () => {
    try {
      if (trackedRunId.current) {
        const data = await getDetectionRun(orgId, trackedRunId.current);
        setRun(data.run);
        return;
      }
      const data = await listDetectionRuns(orgId);
      const latest = latestEsqlPackRun(data.runs || [], systemId);
      setRun(latest);
      if (latest && ["queued", "running"].includes(latest.status)) {
        trackedRunId.current = latest.id;
      }
    } catch {
      // Best-effort status check.
    }
  }, [orgId, systemId]);

  React.useEffect(() => {
    void (async () => {
      try {
        const me = await fetchCurrentUserShared<{ is_staff?: boolean }>();
        setIsStaff(Boolean(me?.is_staff));
      } catch {
        setIsStaff(false);
      }
    })();
  }, []);

  React.useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  React.useEffect(() => {
    if (!run || ["completed", "failed", "skipped", "partial"].includes(run.status)) {
      return;
    }
    const id = window.setInterval(() => void loadRuns(), 2500);
    return () => window.clearInterval(id);
  }, [run, loadRuns]);

  const handleRunDetections = async () => {
    setStarting(true);
    setRunError(null);
    try {
      const data = await startEsqlPackRun(orgId, systemId);
      trackedRunId.current = data.run.id;
      setRun({
        id: data.run.id,
        status: data.run.status,
        system_id: systemId,
        processed_file_id: null,
        rules_total: data.run.rules_total,
        rules_completed: data.run.rules_completed,
        findings_emitted: data.run.findings_emitted,
        error: data.run.error || "",
        started_at: null,
        completed_at: null,
      });
    } catch (err) {
      setRunError(err instanceof Error ? err.message : "Detection run failed");
    } finally {
      setStarting(false);
    }
  };

  const inFlight = Boolean(run && ["queued", "running"].includes(run.status));
  const primaryIp =
    system.ip_addresses?.find((ip) => ip && ip !== "0.0.0.0" && ip !== "127.0.0.1") ||
    (system.ip_address && system.ip_address !== "0.0.0.0" ? system.ip_address : "");
  const displayName = system.hostname || system.name;
  const statusLabel = system.agent_status_label || system.status || "Unknown";
  const isOnline =
    system.agent_status === "online" || system.status?.toLowerCase() === "online";

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-1.5">
          <Link
            href={`/organization/${orgId}/systems`}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Systems
          </Link>
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-border bg-card text-violet-300">
              <Monitor className="h-4 w-4" aria-hidden />
            </span>
            <h2 className="text-2xl font-semibold tracking-tight text-foreground break-all">
              {displayName}
            </h2>
            {system.os ? (
              <Badge variant="outline" className="h-5 px-2 text-[11px] font-medium">
                {system.os_display_name || system.os}
              </Badge>
            ) : null}
            <Badge
              variant="outline"
              className={cn(
                "h-5 px-2 text-[11px] font-medium",
                isOnline
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                  : "border-border bg-muted/40 text-muted-foreground"
              )}
            >
              <span
                className={cn(
                  "mr-1.5 inline-block h-1.5 w-1.5 rounded-full",
                  isOnline ? "bg-emerald-400" : "bg-muted-foreground"
                )}
              />
              {statusLabel}
            </Badge>
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
            {primaryIp ? <span className="font-mono">{primaryIp}</span> : null}
            {system.domain ? <span>{system.domain}</span> : null}
            {system.edr_platform ? (
              <span className="inline-flex items-center gap-1">
                <ShieldCheck className="h-3 w-3 text-violet-400" />
                {system.edr_platform}
              </span>
            ) : null}
            {system.name && system.name !== displayName ? (
              <span className="font-mono text-[11px] opacity-80">{system.name}</span>
            ) : null}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 pt-1">
          {isStaff ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-8 gap-1.5 text-xs"
              disabled={starting || inFlight}
              onClick={() => void handleRunDetections()}
            >
              {starting || inFlight ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              {inFlight
                ? `Scanning ${run?.rules_completed ?? 0}/${run?.rules_total ?? 0}`
                : "Run Detections"}
            </Button>
          ) : null}
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 gap-1.5 text-xs"
            onClick={onOpenAcquire}
          >
            <Download className="h-3.5 w-3.5" />
            Acquire
          </Button>
          <Button asChild size="sm" className="h-8 gap-1.5 text-xs">
            <Link href={buildHostSearchHref(orgId, esSystemName)}>
              <Search className="h-3.5 w-3.5" />
              Open in Search
            </Link>
          </Button>
        </div>
      </div>

      {runError ? (
        <p className="text-xs text-destructive">{runError}</p>
      ) : run && run.status === "completed" ? (
        <p className="text-xs text-muted-foreground">
          Latest ES|QL pack run: {run.rules_completed}/{run.rules_total} rules ·{" "}
          {run.findings_emitted} findings emitted
        </p>
      ) : null}
    </div>
  );
}
