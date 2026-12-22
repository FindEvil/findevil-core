"use client";

import {
  Activity,
  Download,
  FileBox,
  ShieldAlert,
  Tag,
} from "lucide-react";
import { cn } from "@/lib/utils";
import type { HostWorkbenchResponse, HostWorkbenchTabId } from "./types";

interface HostWorkbenchKpiStripProps {
  kpis: HostWorkbenchResponse["kpis"];
  activeTab: HostWorkbenchTabId;
  onSelectTab: (tab: HostWorkbenchTabId) => void;
}

export function HostWorkbenchKpiStrip({
  kpis,
  activeTab,
  onSelectTab,
}: HostWorkbenchKpiStripProps) {
  const highCrit =
    (kpis.detections_by_severity.critical ?? 0) +
    (kpis.detections_by_severity.high ?? 0);
  const totalTagged =
    (kpis.tagged_counts.m ?? 0) + (kpis.tagged_counts.s ?? 0) + (kpis.tagged_counts.g ?? 0);

  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3">
      <button
        type="button"
        onClick={() => onSelectTab("overview")}
        className={cn(
          "rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/40 min-w-0",
          activeTab === "overview" ? "border-primary/60" : "border-border"
        )}
      >
        <div className="flex items-center justify-between gap-1 text-xs font-medium text-muted-foreground">
          <span className="truncate">Detections</span>
          <ShieldAlert className="h-4 w-4 shrink-0 text-orange-400" />
        </div>
        <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
          {kpis.detections_total.toLocaleString()}
        </div>
        <div className="mt-0.5 truncate text-xs text-muted-foreground">
          {highCrit > 0 ? `${highCrit.toLocaleString()} critical / high` : "No critical or high"}
        </div>
      </button>

      <button
        type="button"
        onClick={() => onSelectTab("processes")}
        className={cn(
          "rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/40 min-w-0",
          activeTab === "processes" ? "border-violet-500/70 bg-violet-500/5" : "border-border"
        )}
      >
        <div className="flex items-center justify-between gap-1 text-xs font-medium text-muted-foreground">
          <span className="truncate">Unique Processes</span>
          <Activity className="h-4 w-4 shrink-0 text-violet-400" />
        </div>
        <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
          {kpis.processes_total.toLocaleString()}
        </div>
        <div className="mt-0.5 truncate text-xs text-muted-foreground">
          {kpis.processes_lolbin > 0
            ? `${kpis.processes_lolbin.toLocaleString()} LOLBins`
            : "Execution inventory"}
        </div>
      </button>

      <button
        type="button"
        onClick={() => onSelectTab("filevault")}
        className={cn(
          "rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/40 min-w-0",
          activeTab === "filevault" ? "border-blue-500/70 bg-blue-500/5" : "border-border"
        )}
      >
        <div className="flex items-center justify-between gap-1 text-xs font-medium text-muted-foreground">
          <span className="truncate">FileVault Files</span>
          <FileBox className="h-4 w-4 shrink-0 text-blue-400" />
        </div>
        <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
          {kpis.filevault_total.toLocaleString()}
        </div>
        <div className="mt-0.5 truncate text-xs text-muted-foreground">
          Host-scoped artifacts
        </div>
      </button>

      <button
        type="button"
        onClick={() => onSelectTab("timeline")}
        className={cn(
          "rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/40 min-w-0",
          activeTab === "timeline" ? "border-rose-500/70 bg-rose-500/5" : "border-border"
        )}
      >
        <div className="flex items-center justify-between gap-1 text-xs font-medium text-muted-foreground">
          <span className="truncate">Tagged Evidence</span>
          <Tag className="h-4 w-4 shrink-0 text-rose-400" />
        </div>
        <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
          {totalTagged.toLocaleString()}
        </div>
        <div className="mt-0.5 flex items-center gap-2 text-xs text-muted-foreground tabular-nums">
          <span className="text-rose-300">M: {kpis.tagged_counts.m}</span>
          <span className="text-amber-300">S: {kpis.tagged_counts.s}</span>
          <span className="text-emerald-300">G: {kpis.tagged_counts.g}</span>
        </div>
      </button>

      <button
        type="button"
        onClick={() => onSelectTab("acquisitions")}
        className={cn(
          "rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/40 min-w-0",
          activeTab === "acquisitions" ? "border-teal-500/70 bg-teal-500/5" : "border-border"
        )}
      >
        <div className="flex items-center justify-between gap-1 text-xs font-medium text-muted-foreground">
          <span className="truncate">Acquisitions</span>
          <Download className="h-4 w-4 shrink-0 text-teal-400" />
        </div>
        <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
          {kpis.acquisitions_total.toLocaleString()}
        </div>
        <div className="mt-0.5 truncate text-xs text-muted-foreground">
          {kpis.total_raw_es_records > 0
            ? `${kpis.total_raw_es_records.toLocaleString()} raw records`
            : `${kpis.processed_files_total} parsed files`}
        </div>
      </button>
    </div>
  );
}
