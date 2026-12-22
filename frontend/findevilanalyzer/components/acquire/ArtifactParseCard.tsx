"use client";

import { cn } from "@/lib/utils";
import { processedFileStatusClass } from "./types";
import { formatParseBytes, formatParseDuration } from "./parse-kpi-format";

interface ArtifactParseCardProps {
  fileName: string;
  parserName?: string;
  status: string;
  recordsProcessed?: number;
  failedRecords?: number;
  sizeBytes?: number | null;
  durationMs?: number | null;
  startedAt?: string | null;
  completedAt?: string | null;
  errorMessage?: string | null;
  memoryQueuePosition?: number | null;
}

export function ArtifactParseCard({
  fileName,
  parserName,
  status,
  recordsProcessed = 0,
  failedRecords = 0,
  sizeBytes = null,
  durationMs = null,
  startedAt,
  completedAt,
  errorMessage,
  memoryQueuePosition = null,
}: ArtifactParseCardProps) {
  const terminal = status === "COMPLETED" || status === "FAILED";
  const showMemoryQueue =
    memoryQueuePosition != null &&
    (status === "PENDING" || status === "PARSING");

  return (
    <div className="bg-muted rounded-lg p-4">
      <div className="flex justify-between items-start mb-2 gap-2">
        <div className="min-w-0">
          <h4 className="font-medium truncate">{fileName}</h4>
          {parserName ? (
            <p className="text-sm text-muted-foreground">{parserName}</p>
          ) : null}
        </div>
        <div
          className={cn(
            "px-2 py-1 rounded-full text-xs shrink-0",
            processedFileStatusClass(status)
          )}
        >
          {status}
        </div>
      </div>
      <div className="text-sm flex flex-col gap-1">
        <p>
          Size:{" "}
          <span className="text-primary">{formatParseBytes(sizeBytes)}</span>
          {" · "}
          Elapsed:{" "}
          <span className="text-primary">
            {terminal ? formatParseDuration(durationMs) : "—"}
          </span>
        </p>
        {showMemoryQueue ? (
          <p>
            Memory queue:{" "}
            <span className="text-primary">
              {memoryQueuePosition === 0
                ? "Running now"
                : `Position ${memoryQueuePosition}`}
            </span>
          </p>
        ) : null}
        <p>
          Records:{" "}
          <span className="text-primary">{recordsProcessed.toLocaleString()}</span>
          {failedRecords > 0 ? (
            <>
              {" "}
              / <span className="text-destructive">{failedRecords.toLocaleString()}</span>
            </>
          ) : null}
        </p>
        {startedAt ? (
          <p className="text-muted-foreground">
            Started: {new Date(startedAt).toLocaleString()}
          </p>
        ) : null}
        {completedAt ? (
          <p className="text-muted-foreground">
            Completed: {new Date(completedAt).toLocaleString()}
          </p>
        ) : null}
        {errorMessage ? <p className="text-destructive">Error: {errorMessage}</p> : null}
      </div>
    </div>
  );
}
