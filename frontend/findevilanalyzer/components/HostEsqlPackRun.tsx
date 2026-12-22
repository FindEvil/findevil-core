"use client";

import * as React from "react";
import { Loader2, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { latestEsqlPackRun, startEsqlPackRun } from "@/lib/detection-editor";
import {
  getDetectionRun,
  listDetectionRuns,
  type DetectionRunSummary,
} from "@/lib/detection-api";
import { fetchCurrentUserShared } from "@/lib/shared-api-cache";

export function HostEsqlPackRun({
  orgId,
  systemId,
}: {
  orgId: string | number;
  systemId: number;
}) {
  const [isStaff, setIsStaff] = React.useState(false);
  const [run, setRun] = React.useState<DetectionRunSummary | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [starting, setStarting] = React.useState(false);
  const trackedRunId = React.useRef<number | null>(null);

  const loadRuns = React.useCallback(async () => {
    try {
      if (trackedRunId.current) {
        const data = await getDetectionRun(String(orgId), trackedRunId.current);
        setRun(data.run);
        return;
      }
      const data = await listDetectionRuns(String(orgId));
      const latest = latestEsqlPackRun(data.runs || [], systemId);
      setRun(latest);
      if (latest && ["queued", "running"].includes(latest.status)) {
        trackedRunId.current = latest.id;
      }
    } catch {
      // progress is best-effort
    }
  }, [orgId, systemId]);

  React.useEffect(() => {
    void (async () => {
      try {
        const me = await fetchCurrentUserShared<{ is_staff?: boolean }>();
        if (!me) return;
        setIsStaff(Boolean(me.is_staff));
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
    const id = window.setInterval(() => {
      void loadRuns();
    }, 2000);
    return () => window.clearInterval(id);
  }, [run, loadRuns]);

  const handleRun = async () => {
    setStarting(true);
    setError(null);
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
      setError(err instanceof Error ? err.message : "Pack run failed");
    } finally {
      setStarting(false);
    }
  };

  const inFlight = run && ["queued", "running"].includes(run.status);

  return (
    <Card>
      <CardHeader>
        <CardTitle>ES|QL platform pack</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <p className="text-sm text-muted-foreground">
          Run in-app Sigma Detections against this Host. Matches upsert Findings tagged
          engine=esql. Classic Hayabusa autorun is unchanged.
        </p>
        {isStaff && (
          <Button onClick={handleRun} disabled={starting || Boolean(inFlight)}>
            {starting || inFlight ? (
              <Loader2 className="mr-2 size-4 animate-spin" />
            ) : (
              <Play className="mr-2 size-4" />
            )}
            Run platform pack
          </Button>
        )}
        {run && (
          <p className="text-sm text-muted-foreground">
            Detection run {run.id}: {run.status}
            {run.rules_total
              ? ` · ${run.rules_completed}/${run.rules_total} rules · ${run.findings_emitted} findings`
              : ""}
          </p>
        )}
        {error && <p className="text-sm text-destructive">{error}</p>}
      </CardContent>
    </Card>
  );
}
