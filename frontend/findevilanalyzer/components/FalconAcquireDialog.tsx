"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Loader2 } from "lucide-react";
import { apiFetch } from "@/lib/api-client";

type AcquirePhase =
  | "idle"
  | "queued"
  | "connecting"
  | "uploading"
  | "downloading"
  | "extracting"
  | "cloud_upload"
  | "complete"
  | "failed";

interface FalconAcquireDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  systemId: number;
  systemOs?: string;
  onSuccess?: (savedFilename: string) => void;
}

const PHASE_LABELS: Record<string, string> = {
  queued: "Queued…",
  connecting: "Connecting to host via Falcon RTR…",
  uploading: "Uploading file from host to Falcon cloud…",
  downloading: "Downloading file from Falcon cloud…",
  extracting: "Extracting file from Falcon 7z archive…",
  cloud_upload: "Uploading acquisition to organization storage…",
  complete: "Acquisition complete",
  running: "Working…",
};

function defaultPlaceholder(os?: string): string {
  const normalized = (os || "Windows").toLowerCase();
  if (normalized.includes("linux") || normalized.includes("mac")) {
    return "/etc/hosts";
  }
  return "C:\\Windows\\System32\\drivers\\etc\\hosts";
}

export function FalconAcquireDialog({
  open,
  onOpenChange,
  systemId,
  systemOs,
  onSuccess,
}: FalconAcquireDialogProps) {
  const [filePath, setFilePath] = useState("");
  const [phase, setPhase] = useState<AcquirePhase>("idle");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [savedFilename, setSavedFilename] = useState("");
  const [extractedFiles, setExtractedFiles] = useState<string[]>([]);
  const [cloudUploadWarning, setCloudUploadWarning] = useState("");
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const stopPolling = useCallback(() => {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);

  const reset = useCallback(() => {
    stopPolling();
    setPhase("idle");
    setMessage("");
    setError("");
    setSavedFilename("");
    setExtractedFiles([]);
    setCloudUploadWarning("");
  }, [stopPolling]);

  useEffect(() => {
    if (!open) {
      reset();
      setFilePath("");
    }
    return () => stopPolling();
  }, [open, reset, stopPolling]);

  const applyCompletePayload = useCallback(
    (data: {
      saved_filename?: string;
      extracted_files?: string[];
      message?: string;
      cloud_uploaded?: boolean;
      cloud_upload_error?: string | null;
    }) => {
      const name = data.saved_filename || "";
      const extracted = Array.isArray(data.extracted_files) ? data.extracted_files : [];
      setSavedFilename(name);
      setExtractedFiles(extracted);
      setCloudUploadWarning(data.cloud_upload_error || "");

      let completionMessage = "";
      if (extracted.length) {
        completionMessage = `Extracted ${extracted.length} file(s) from Falcon archive.`;
      } else if (name) {
        completionMessage = `Saved to acquisitions/${name}`;
      } else {
        completionMessage = data.message || "File saved to acquisitions folder.";
      }

      if (data.cloud_uploaded) {
        completionMessage += " Uploaded to organization storage.";
      }

      setMessage(completionMessage);
      onSuccess?.(name);
    },
    [onSuccess]
  );

  const pollStatus = useCallback(
    (taskId: string) => {
      stopPolling();
      pollRef.current = setInterval(async () => {
        try {
          const response = await apiFetch(
            `/api/systems/${systemId}/acquire/${taskId}/`
          );
          const data = await response.json();
          const status = (data.status || "") as string;

          if (data.message) {
            setMessage(data.message);
          }

          if (["queued", "connecting", "uploading", "downloading", "extracting", "cloud_upload", "running"].includes(status)) {
            setPhase(status as AcquirePhase);
            return;
          }

          stopPolling();

          if (status === "complete") {
            setPhase("complete");
            applyCompletePayload(data);
            return;
          }

          setPhase("failed");
          setError(data.error || "Acquisition failed.");
        } catch (err) {
          stopPolling();
          setPhase("failed");
          setError(err instanceof Error ? err.message : "Failed to poll status.");
        }
      }, 2500);
    },
    [applyCompletePayload, stopPolling, systemId]
  );

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    const trimmed = filePath.trim();
    if (!trimmed) {
      setError("Enter a file path on the remote host.");
      return;
    }

    reset();
    setPhase("queued");
    setMessage("Starting acquisition…");
    setError("");

    try {
      const response = await apiFetch(`/api/systems/${systemId}/acquire/`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ file_path: trimmed }),
      });
      const data = await response.json();

      if (!response.ok) {
        setPhase("failed");
        setError(data.error || `Request failed (${response.status})`);
        return;
      }

      if (data.status === "failed") {
        setPhase("failed");
        setError(data.error || "Acquisition failed.");
        return;
      }

      if (data.status === "complete") {
        setPhase("complete");
        applyCompletePayload(data);
        return;
      }

      if (!data.task_id) {
        setPhase("failed");
        setError("No task ID returned from server.");
        return;
      }

      pollStatus(data.task_id);
    } catch (err) {
      setPhase("failed");
      setError(err instanceof Error ? err.message : "Failed to start acquisition.");
    }
  };

  const isBusy = phase !== "idle" && phase !== "complete" && phase !== "failed";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Acquire file from endpoint</DialogTitle>
          <DialogDescription>
            Pull a file from this host via CrowdStrike Falcon Real Time Response.
            Falcon wraps files in a password-protected <strong>7z</strong> archive
            (password: <code className="font-mono text-xs">infected</code> — not a ZIP).
            The app saves the archive and auto-extracts the contents under{" "}
            <code className="font-mono text-xs">acquisitions/</code>.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="falcon-acquire-path">Remote file path</Label>
            <Input
              id="falcon-acquire-path"
              value={filePath}
              onChange={(e) => setFilePath(e.target.value)}
              placeholder={defaultPlaceholder(systemOs)}
              disabled={isBusy}
              autoComplete="off"
            />
          </div>

          {isBusy && (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin shrink-0" />
              <span>{PHASE_LABELS[phase] || message || "Working…"}</span>
            </div>
          )}

          {phase === "complete" && (
            <Alert className="border-green-600/30 bg-green-950/20">
              <AlertDescription>
                {message}
                {savedFilename ? (
                  <span className="mt-1 block font-mono text-xs">Archive: {savedFilename}</span>
                ) : null}
                {extractedFiles.length > 0 ? (
                  <span className="mt-1 block text-xs">
                    Extracted: {extractedFiles.map((f) => f.split("/").pop()).join(", ")}
                  </span>
                ) : null}
              </AlertDescription>
            </Alert>
          )}

          {phase === "complete" && cloudUploadWarning ? (
            <Alert>
              <AlertDescription>
                Acquisition saved locally, but cloud upload failed: {cloudUploadWarning}
              </AlertDescription>
            </Alert>
          ) : null}

          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={isBusy}
            >
              {phase === "complete" ? "Close" : "Cancel"}
            </Button>
            <Button type="submit" disabled={isBusy || !filePath.trim()}>
              {isBusy ? (
                <>
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                  Acquiring…
                </>
              ) : (
                "Acquire"
              )}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export default FalconAcquireDialog;
