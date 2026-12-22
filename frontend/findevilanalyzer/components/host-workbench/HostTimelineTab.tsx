"use client";

import * as React from "react";
import Link from "next/link";
import {
  ChevronDown,
  ChevronRight,
  Clock,
  Search,
  ShieldAlert,
  Tag,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import {
  ResizableDetailSheet,
  SHEET_SELECTABLE_ROW_ATTR,
} from "@/components/ResizableDetailSheet";
import {
  buildHostSearchHref,
  formatUtcDateTime,
  severityBadgeClass,
  type HostTimelineEventItem,
} from "./types";

interface HostTimelineTabProps {
  orgId: string;
  esSystemName: string;
  totalRawRecords: number;
  events: HostTimelineEventItem[];
  undatedEvents: HostTimelineEventItem[];
}

type TimelineFilter = "all" | "m" | "s" | "detection";

function formatGap(newerIso: string | null, olderIso: string | null): string | null {
  if (!newerIso || !olderIso) return null;
  const a = new Date(newerIso).getTime();
  const b = new Date(olderIso).getTime();
  if (Number.isNaN(a) || Number.isNaN(b)) return null;
  const diffSec = Math.round(Math.abs(a - b) / 1000);
  if (diffSec < 3600) return null;
  if (diffSec < 86400) {
    const h = Math.round(diffSec / 3600);
    return `${h} ${h === 1 ? "hour" : "hours"} gap`;
  }
  const d = Math.round(diffSec / 86400);
  return `${d} ${d === 1 ? "day" : "days"} gap`;
}

export function HostTimelineTab({
  orgId,
  esSystemName,
  totalRawRecords,
  events,
  undatedEvents,
}: HostTimelineTabProps) {
  const [filter, setFilter] = React.useState<TimelineFilter>("all");
  const [showUndated, setShowUndated] = React.useState(false);
  const [selected, setSelected] = React.useState<HostTimelineEventItem | null>(null);

  const filtered = React.useMemo(() => {
    return events.filter((ev) => {
      if (filter === "all") return true;
      if (filter === "detection") return ev.kind === "detection";
      return ev.kind === "tagged" && ev.tag === filter;
    });
  }, [events, filter]);

  const counts = React.useMemo(() => {
    let m = 0;
    let s = 0;
    let d = 0;
    for (const ev of events) {
      if (ev.kind === "detection") d += 1;
      else if (ev.tag === "m") m += 1;
      else if (ev.tag === "s") s += 1;
    }
    return { all: events.length, m, s, d };
  }, [events]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {(
            [
              ["all", `All (${counts.all})`],
              ["m", `Malicious (${counts.m})`],
              ["s", `Suspicious (${counts.s})`],
              ["detection", `Detections (${counts.d})`],
            ] as [TimelineFilter, string][]
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setFilter(id)}
              className={cn(
                "rounded-full border px-2.5 py-1 text-xs transition-colors tabular-nums",
                filter === id
                  ? "border-primary bg-primary/15 text-foreground"
                  : "border-border bg-card text-muted-foreground hover:text-foreground"
              )}
            >
              {label}
            </button>
          ))}
        </div>

        <Button asChild size="sm" className="h-8 gap-1.5 text-xs">
          <Link href={buildHostSearchHref(orgId, esSystemName)}>
            <Search className="h-3.5 w-3.5" />
            {totalRawRecords > 0
              ? `Explore all ${totalRawRecords.toLocaleString()} raw events in Search`
              : "Explore raw events in Search"}
          </Link>
        </Button>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-lg border border-border bg-card p-10 text-center space-y-3">
          <Clock className="mx-auto h-6 w-6 text-muted-foreground" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-foreground">
              No key timeline events for this host yet
            </p>
            <p className="mx-auto max-w-md text-xs text-muted-foreground">
              Tagged evidence (Malicious / Suspicious) and high-signal detections automatically build this host timeline. For raw artifact logs, open Search.
            </p>
          </div>
          <Button asChild variant="outline" size="sm" className="h-8 gap-1.5 text-xs">
            <Link href={buildHostSearchHref(orgId, esSystemName)}>
              <Search className="h-3.5 w-3.5" />
              Open host in Search
            </Link>
          </Button>
        </div>
      ) : (
        <div className="space-y-2">
          {filtered.map((ev, idx) => {
            const gap = idx > 0 ? formatGap(filtered[idx - 1].timestamp, ev.timestamp) : null;
            const railClass =
              ev.kind === "detection"
                ? "border-l-orange-500"
                : ev.tag === "m"
                  ? "border-l-rose-500"
                  : ev.tag === "s"
                    ? "border-l-amber-500"
                    : "border-l-emerald-500";
            return (
              <React.Fragment key={ev.id}>
                {gap ? (
                  <div className="flex items-center gap-2 py-1 pl-4 text-[11px] text-muted-foreground">
                    <span className="h-px w-6 bg-border" />
                    <span>{gap}</span>
                  </div>
                ) : null}
                <button
                  type="button"
                  {...{ [SHEET_SELECTABLE_ROW_ATTR]: "true" }}
                  onClick={() => setSelected(ev)}
                  className={cn(
                    "w-full rounded-md border border-border border-l-4 bg-card px-4 py-3 text-left transition-colors hover:bg-muted/30 space-y-1.5",
                    railClass,
                    selected?.id === ev.id && "ring-1 ring-violet-500/60"
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground tabular-nums">
                      <span className="font-mono">{formatUtcDateTime(ev.timestamp)}</span>
                      <Badge variant="outline" className="h-4 px-1.5 text-[10px] uppercase">
                        {ev.artifact_type}
                      </Badge>
                      {ev.kind === "tagged" && ev.tag ? (
                        <Badge
                          variant="outline"
                          className={cn(
                            "h-4 px-1.5 text-[10px] gap-1",
                            ev.tag === "m"
                              ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                              : ev.tag === "s"
                                ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                                : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          )}
                        >
                          <Tag className="h-2.5 w-2.5" />
                          {ev.tag === "m" ? "Malicious" : ev.tag === "s" ? "Suspicious" : "Good"}
                        </Badge>
                      ) : null}
                      {ev.kind === "detection" && ev.severity ? (
                        <Badge
                          variant="outline"
                          className={cn(
                            "h-4 px-1.5 text-[10px] gap-1 capitalize",
                            severityBadgeClass(ev.severity)
                          )}
                        >
                          <ShieldAlert className="h-2.5 w-2.5" />
                          {ev.severity}
                        </Badge>
                      ) : null}
                    </div>
                    {ev.event_code ? (
                      <span className="text-[11px] text-muted-foreground tabular-nums">
                        Event {ev.event_code}
                      </span>
                    ) : null}
                  </div>
                  <p className="text-sm font-medium text-foreground line-clamp-2">{ev.title}</p>
                  {ev.channel ? (
                    <p className="text-[11px] text-muted-foreground">{ev.channel}</p>
                  ) : null}
                </button>
              </React.Fragment>
            );
          })}
        </div>
      )}

      {undatedEvents.length > 0 ? (
        <div className="rounded-lg border border-border bg-card">
          <button
            type="button"
            onClick={() => setShowUndated((v) => !v)}
            className="flex w-full items-center justify-between px-4 py-2.5 text-left text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            <span>Undated records ({undatedEvents.length})</span>
            {showUndated ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
          </button>
          {showUndated ? (
            <div className="border-t border-border divide-y divide-border px-4">
              {undatedEvents.map((ev) => (
                <button
                  key={ev.id}
                  type="button"
                  {...{ [SHEET_SELECTABLE_ROW_ATTR]: "true" }}
                  onClick={() => setSelected(ev)}
                  className="w-full py-2.5 text-left hover:bg-muted/20 space-y-0.5"
                >
                  <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                    <Badge variant="outline" className="h-4 px-1.5 text-[10px] uppercase">
                      {ev.artifact_type}
                    </Badge>
                    <span>No valid timestamp</span>
                  </div>
                  <p className="text-xs font-medium text-foreground">{ev.title}</p>
                </button>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}

      <ResizableDetailSheet
        open={selected !== null}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        storageKey="host-timeline-detail-width"
        resizeLabel="Resize timeline detail panel"
        closeLabel="Close timeline detail panel"
      >
        {selected ? (
          <div className="flex h-full min-h-0 flex-col">
            <div className="border-b border-border px-5 py-4 space-y-2">
              <div className="flex flex-wrap items-center gap-2 pr-6">
                <Badge variant="outline" className="h-5 px-1.5 text-[10px] uppercase">
                  {selected.artifact_type}
                </Badge>
                {selected.severity ? (
                  <Badge
                    variant="outline"
                    className={cn(
                      "h-5 px-1.5 text-[10px] capitalize",
                      severityBadgeClass(selected.severity)
                    )}
                  >
                    {selected.severity}
                  </Badge>
                ) : null}
                <span className="font-mono text-xs text-muted-foreground tabular-nums">
                  {formatUtcDateTime(selected.timestamp)}
                </span>
              </div>
              <h3 className="text-base font-semibold text-foreground leading-snug">
                {selected.title}
              </h3>
              <Button asChild size="sm" className="h-7 gap-1.5 text-xs">
                <Link
                  href={buildHostSearchHref(
                    orgId,
                    esSystemName,
                    selected.details.process_name || undefined
                  )}
                >
                  <Search className="h-3 w-3" />
                  Open in Search
                </Link>
              </Button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 space-y-3 text-xs">
              {selected.channel ? (
                <div>
                  <div className="text-[11px] text-muted-foreground">Channel</div>
                  <div className="mt-0.5 text-foreground">{selected.channel}</div>
                </div>
              ) : null}
              {Object.entries(selected.details)
                .filter(([, v]) => Boolean(v))
                .map(([k, v]) => (
                  <div key={k}>
                    <div className="text-[11px] uppercase tracking-wider text-muted-foreground">
                      {k.replace(/_/g, " ")}
                    </div>
                    <p className="mt-0.5 break-all rounded border border-border bg-muted/20 p-2 font-mono text-[11px] text-foreground">
                      {v}
                    </p>
                  </div>
                ))}
            </div>
          </div>
        ) : null}
      </ResizableDetailSheet>
    </div>
  );
}
