"use client";

import * as React from "react";
import Link from "next/link";
import { Loader2 } from "lucide-react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { apiFetch } from "@/lib/api-client";
import { orgFileVaultHref } from "@/lib/filevault-resident-presence";

type Phase = "confirm" | "queued" | "running" | "complete" | "failed";

interface SentinelOneThreatFileFetchDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  orgId: string;
  systemId: number;
  threatId: string;
  filePath?: string | null;
  hostName?: string | null;
}

const PHASE_LABELS: Record<string, string> = {
  looking_up: "Looking up threat…",
  requesting: "Requesting threat file from SentinelOne…",
  waiting: "Waiting for SentinelOne to prepare the archive…",
  downloading: "Downloading archive…",
  extracting: "Extracting threat file…",
  storing: "Storing in FileVault…",
};

export function SentinelOneThreatFileFetchDialog({
  open,
  onOpenChange,
  orgId,
  systemId,
  threatId,
  filePath,
  hostName,
}: SentinelOneThreatFileFetchDialogProps) {
  const [phase, setPhase] = React.useState<Phase>("confirm");
  const [message, setMessage] = React.useState("");
  const [error, setError] = React.useState("");
  const [fileId, setFileId] = React.useState<number | null>(null);
  const [taskId, setTaskId] = React.useState<string | null>(null);
  const pollRef = React.useRef<ReturnType<typeof setInterval> | null>(null);

  const stopPolling = React.useCallback(() => {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);

  const reset = React.useCallback(() => {
    stopPolling();
    setPhase("confirm");
    setMessage("");
    setError("");
    setFileId(null);
    setTaskId(null);
  }, [stopPolling]);

  React.useEffect(() => {
    if (!open) reset();
    return () => stopPolling();
  }, [open, reset, stopPolling]);

  const pollStatus = React.useCallback(
    (celeryTaskId: string) => {
      stopPolling();
      pollRef.current = setInterval(async () => {
        try {
          const res = await apiFetch(
            `/api/systems/${systemId}/filevault/acquire/${encodeURIComponent(celeryTaskId)}/`
          );
          if (!res.ok) {
            if (res.status === 404) return;
            const data = await res.json().catch(() => ({}));
            setError(
              typeof data.error === "string" ? data.error : `Status failed (${res.status})`
            );
            setPhase("failed");
            stopPolling();
            return;
          }
          const data = (await res.json()) as {
            state?: string;
            phase?: string;
            message?: string;
            success?: boolean;
            error?: string;
            filevault_file_id?: number;
          };
          const state = (data.state || "").toUpperCase();
          if (state === "PROGRESS") {
            setPhase("running");
            setMessage(
              PHASE_LABELS[data.phase || ""] || data.message || "Working…"
            );
            return;
          }
          if (state === "SUCCESS") {
            stopPolling();
            if (data.success === false) {
              setError(data.error || "Fetch failed.");
              setPhase("failed");
              return;
            }
            setFileId(
              typeof data.filevault_file_id === "number"
                ? data.filevault_file_id
                : null
            );
            setPhase("complete");
            setMessage("Threat file stored in FileVault.");
            return;
          }
          if (state === "FAILURE") {
            stopPolling();
            setError(data.error || "Fetch failed.");
            setPhase("failed");
          }
        } catch (e) {
          stopPolling();
          setError(e instanceof Error ? e.message : "Status poll failed");
          setPhase("failed");
        }
      }, 2000);
    },
    [stopPolling, systemId]
  );

  const startFetch = async () => {
    setError("");
    setPhase("queued");
    setMessage("Queueing SentinelOne threat file fetch…");
    try {
      const res = await apiFetch(`/api/systems/${systemId}/filevault/acquire/`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          source: "sentinelone",
          threat_id: threatId,
          confirmed: true,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(
          typeof data.error === "string"
            ? data.error
            : `Fetch failed (${res.status})`
        );
        setPhase("failed");
        return;
      }
      const celeryId = String(data.celery_task_id || "");
      setTaskId(celeryId || null);
      setPhase("running");
      setMessage("Fetch queued…");
      if (celeryId) pollStatus(celeryId);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Fetch failed");
      setPhase("failed");
    }
  };

  const vaultHref = orgFileVaultHref(orgId, {
    systemId,
    fileId: fileId ?? undefined,
  });

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Fetch threat file into FileVault?</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="space-y-2 text-sm text-muted-foreground">
              <p>
                This requests the file SentinelOne flagged for this threat and
                stores it in FileVault with a <span className="font-mono">.dontrun</span>{" "}
                name. The archive password is never shown or logged.
              </p>
              {hostName ? (
                <p className="font-mono text-xs text-foreground">Host: {hostName}</p>
              ) : null}
              {filePath ? (
                <p className="font-mono text-xs text-foreground break-all">
                  Path: {filePath}
                </p>
              ) : null}
              <p className="font-mono text-xs">Threat id: {threatId}</p>
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>

        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}

        {phase === "running" || phase === "queued" ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" />
            <span>{message || "Working…"}</span>
          </div>
        ) : null}

        {phase === "complete" ? (
          <div className="space-y-2 text-sm">
            <p>{message}</p>
            <Button asChild size="sm" variant="outline">
              <Link href={vaultHref}>Open in FileVault</Link>
            </Button>
            {taskId ? (
              <p className="font-mono text-xs text-muted-foreground">
                task={taskId}
              </p>
            ) : null}
          </div>
        ) : null}

        <AlertDialogFooter>
          {phase === "confirm" ? (
            <>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction onClick={(e) => {
                e.preventDefault();
                void startFetch();
              }}>
                Fetch into FileVault
              </AlertDialogAction>
            </>
          ) : (
            <Button variant="outline" onClick={() => onOpenChange(false)}>
              Close
            </Button>
          )}
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
