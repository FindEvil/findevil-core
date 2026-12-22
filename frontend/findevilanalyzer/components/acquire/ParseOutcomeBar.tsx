"use client";

import { cn } from "@/lib/utils";
import { isParseInProgress } from "./types";
import type { AcquisitionJobResult } from "./types";

interface ParseOutcomeBarProps {
  parseStatus?: AcquisitionJobResult["parse_status"];
  parseProgressPercent?: number | null;
  summary?: AcquisitionJobResult["parse_summary"];
  /** Discovery finished but ProcessedFile rows are not linked in the API yet. */
  pendingParse?: boolean;
  /** Tighter layout for acquisition list cards */
  compact?: boolean;
  className?: string;
}

interface BarSegment {
  flex: number;
  className: string;
  label: string;
  count: number;
}

function SegmentedBar({
  segments,
  heightClass = "h-3",
  className,
}: {
  segments: BarSegment[];
  heightClass?: string;
  className?: string;
}) {
  const total = segments.reduce((sum, segment) => sum + segment.flex, 0);
  if (total <= 0) return null;

  return (
    <div
      className={cn(
        "flex w-full overflow-hidden rounded-full bg-muted/40 shadow-inner ring-1 ring-border/50",
        heightClass,
        className
      )}
      role="progressbar"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round((segments[0]?.flex ?? 0) / total * 100)}
    >
      {segments.map((segment) => {
        const share = total > 0 ? segment.flex / total : 0;
        const minWidth = segment.flex > 0 && share < 0.008 ? "0.4rem" : undefined;
        return (
          <div
            key={segment.label}
            className={cn("min-w-0 transition-all duration-500 ease-out", segment.className)}
            style={{ flex: segment.flex, minWidth }}
            title={`${segment.label}: ${segment.count.toLocaleString()}`}
          />
        );
      })}
    </div>
  );
}

function LegendItem({
  colorClass,
  label,
  count,
}: {
  colorClass: string;
  label: string;
  count: number;
}) {
  return (
    <span className="inline-flex items-center gap-1.5 text-muted-foreground">
      <span className={cn("h-2 w-2 shrink-0 rounded-full", colorClass)} aria-hidden />
      <span>
        <span className="text-foreground font-medium tabular-nums">{count.toLocaleString()}</span>{" "}
        {label}
      </span>
    </span>
  );
}

export function ParseOutcomeBar({
  parseStatus,
  parseProgressPercent,
  summary,
  pendingParse = false,
  compact = false,
  className,
}: ParseOutcomeBarProps) {
  const filesTotal = summary?.files_total ?? 0;
  const filesCompleted = summary?.files_completed ?? 0;
  const filesFailed = summary?.files_failed ?? 0;
  const filesParsing = summary?.files_parsing ?? 0;
  const filesPending = summary?.files_pending ?? 0;
  const recordsIndexed = summary?.records_indexed ?? 0;
  const recordsFailed = summary?.records_failed ?? 0;
  const recordsOk = Math.max(0, recordsIndexed - recordsFailed);

  const inProgress = isParseInProgress(parseStatus, parseProgressPercent) || pendingParse;
  const hasFileBreakdown = filesTotal > 0;

  const fileSegments: BarSegment[] = [
    {
      flex: filesCompleted,
      count: filesCompleted,
      label: "parsed",
      className: "bg-emerald-500 dark:bg-emerald-400",
    },
    {
      flex: filesFailed,
      count: filesFailed,
      label: "failed",
      className: "bg-destructive",
    },
    {
      flex: filesParsing,
      count: filesParsing,
      label: "parsing",
      className: "bg-primary animate-pulse",
    },
    {
      flex: filesPending,
      count: filesPending,
      label: "pending",
      className: "bg-muted-foreground/40",
    },
  ].filter((segment) => segment.flex > 0);

  const recordSegments: BarSegment[] = [
    {
      flex: recordsOk,
      count: recordsOk,
      label: "indexed",
      className: "bg-emerald-500/80 dark:bg-emerald-400/80",
    },
    {
      flex: recordsFailed,
      count: recordsFailed,
      label: "record errors",
      className: "bg-destructive/90",
    },
  ].filter((segment) => segment.flex > 0);

  const showRecordBar = recordsIndexed > 0 && (recordsFailed > 0 || !compact);
  const showFallbackBar = (!hasFileBreakdown && inProgress) || pendingParse;

  if (!hasFileBreakdown && !showFallbackBar && !showRecordBar) {
    return null;
  }

  return (
    <div className={cn("space-y-2", className)}>
      {hasFileBreakdown ? (
        <div className="space-y-1.5">
          {!compact ? (
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="text-muted-foreground font-medium">File parsing</span>
              <span className="text-muted-foreground tabular-nums">
                {filesCompleted + filesFailed + filesParsing + filesPending}/{filesTotal}
              </span>
            </div>
          ) : null}
          <SegmentedBar
            segments={fileSegments}
            heightClass={compact ? "h-2" : "h-3"}
          />
          <div className={cn("flex flex-wrap gap-x-4 gap-y-1", compact ? "text-[11px]" : "text-xs")}>
            {filesCompleted > 0 ? (
              <LegendItem
                colorClass="bg-emerald-500 dark:bg-emerald-400"
                label="parsed"
                count={filesCompleted}
              />
            ) : null}
            {filesFailed > 0 ? (
              <LegendItem colorClass="bg-destructive" label="failed" count={filesFailed} />
            ) : null}
            {filesParsing > 0 ? (
              <LegendItem colorClass="bg-primary" label="parsing" count={filesParsing} />
            ) : null}
            {filesPending > 0 ? (
              <LegendItem
                colorClass="bg-muted-foreground/40"
                label="pending"
                count={filesPending}
              />
            ) : null}
          </div>
        </div>
      ) : null}

      {showFallbackBar ? (
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
            <span className="font-medium">
              {pendingParse && !isParseInProgress(parseStatus, parseProgressPercent)
                ? "Starting parse pipeline…"
                : parseStatus === "pending"
                  ? "Waiting to parse"
                  : "Parsing artifacts"}
            </span>
            <span className="tabular-nums">{parseProgressPercent ?? 0}%</span>
          </div>
          <div className="h-3 w-full overflow-hidden rounded-full bg-muted/40 shadow-inner ring-1 ring-border/50">
            <div
              className="h-full bg-primary transition-all duration-500 ease-out"
              style={{ width: `${parseProgressPercent ?? 0}%` }}
            />
          </div>
        </div>
      ) : null}

      {showRecordBar ? (
        <div className="space-y-1.5">
          <div className={cn("flex items-center justify-between gap-2", compact ? "text-[11px]" : "text-xs")}>
            <span className="text-muted-foreground font-medium">Records indexed</span>
            {recordsFailed > 0 ? (
              <span className="text-rose-600 dark:text-rose-400 tabular-nums">
                {recordsIndexed.toLocaleString()} indexed · {recordsFailed.toLocaleString()} errors
              </span>
            ) : (
              <span className="text-muted-foreground tabular-nums">
                {recordsIndexed.toLocaleString()}
              </span>
            )}
          </div>
          <SegmentedBar
            segments={recordSegments}
            heightClass={compact ? "h-1.5" : "h-2"}
          />
          {!compact && recordsFailed > 0 ? (
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
              <LegendItem
                colorClass="bg-emerald-500/80 dark:bg-emerald-400/80"
                label="indexed"
                count={recordsOk}
              />
              <LegendItem
                colorClass="bg-destructive/90"
                label="record errors"
                count={recordsFailed}
              />
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
