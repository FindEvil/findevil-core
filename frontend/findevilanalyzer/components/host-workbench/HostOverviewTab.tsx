"use client";

import Link from "next/link";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Database,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { HostFactGrid, type HostFact } from "@/components/host-detail/HostFactGrid";
import { HostNetworkPanel } from "@/components/host-detail/HostNetworkPanel";
import { cn } from "@/lib/utils";
import {
  formatUtcDateTime,
  severityBadgeClass,
  sourceBadgeLabel,
  type HostWorkbenchResponse,
  type HostWorkbenchTabId,
} from "./types";

interface HostOverviewTabProps {
  orgId: string;
  data: HostWorkbenchResponse;
  onSelectTab: (tab: HostWorkbenchTabId) => void;
}

export function HostOverviewTab({
  orgId,
  data,
  onSelectTab,
}: HostOverviewTabProps) {
  const { system, artifact_coverage, top_detections, notable_processes } = data;

  const facts: HostFact[] = [
    { label: "Hostname", value: system.hostname || system.name, copyText: system.hostname || system.name, mono: true },
    { label: "Operating System", value: system.os_display_name || system.os || "—" },
    { label: "OS Version", value: system.os_version || "—", mono: Boolean(system.os_version) },
    {
      label: "Domain / Workgroup",
      value:
        system.domain ||
        system.domain_info?.dns_domain ||
        system.domain_info?.workgroup ||
        "—",
    },
    { label: "Primary IP", value: system.ip_address && system.ip_address !== "0.0.0.0" ? system.ip_address : "—", copyText: system.ip_address && system.ip_address !== "0.0.0.0" ? system.ip_address : null, mono: true },
    { label: "Agent / Status", value: system.agent_status_label || system.status || "—" },
    { label: "EDR Platform", value: system.edr_platform || "None linked" },
    { label: "EDR Last Seen", value: system.edr_last_seen ? formatUtcDateTime(system.edr_last_seen) : "—" },
  ];

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
      {/* Left column: Host profile, network, artifact coverage */}
      <div className="xl:col-span-7 space-y-5 min-w-0">
        <Card className="bg-card border-border">
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-medium text-foreground">
              Host Profile & Network
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-5">
            <HostFactGrid facts={facts} />
            <div className="border-t border-border pt-4">
              <HostNetworkPanel
                ipAddresses={system.ip_addresses}
                interfaces={system.network_interfaces}
                metadata={system.system_metadata}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="bg-card border-border">
          <CardHeader className="pb-3 flex flex-row items-center justify-between gap-2 space-y-0">
            <CardTitle className="text-sm font-medium text-foreground flex items-center gap-2">
              <Database className="h-4 w-4 text-muted-foreground" />
              Artifact Coverage
            </CardTitle>
            <span className="text-xs text-muted-foreground tabular-nums">
              {artifact_coverage.length} artifact{" "}
              {artifact_coverage.length === 1 ? "type" : "types"}
            </span>
          </CardHeader>
          <CardContent>
            {artifact_coverage.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No parsed evidence files on this host yet. Use Acquire to collect from an EDR or upload offline evidence.
              </p>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {artifact_coverage.map((item) => {
                  const ok = item.latest_status === "COMPLETED";
                  const fail = item.latest_status === "FAILED";
                  return (
                    <div
                      key={item.file_type}
                      className="rounded-md border border-border bg-muted/20 px-3 py-2.5 min-w-0"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-semibold uppercase tracking-wide text-foreground">
                          {item.file_type}
                        </span>
                        {ok ? (
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                        ) : fail ? (
                          <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                        ) : (
                          <span className="h-2 w-2 shrink-0 rounded-full bg-amber-400" />
                        )}
                      </div>
                      <div className="mt-1 text-xs text-muted-foreground tabular-nums">
                        {item.records_processed.toLocaleString()} records · {item.files_count}{" "}
                        {item.files_count === 1 ? "file" : "files"}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Right column: Top detections & Notable processes */}
      <div className="xl:col-span-5 space-y-5 min-w-0">
        <Card className="bg-card border-border">
          <CardHeader className="pb-3 flex flex-row items-center justify-between gap-2 space-y-0">
            <CardTitle className="text-sm font-medium text-foreground flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-orange-400" />
              Top Detections
            </CardTitle>
            <Button asChild variant="ghost" size="sm" className="h-7 px-2 text-xs">
              <Link href={`/organization/${orgId}/detections`}>
                View all
                <ArrowRight className="ml-1 h-3 w-3" />
              </Link>
            </Button>
          </CardHeader>
          <CardContent>
            {top_detections.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No detections recorded for this host yet.
              </p>
            ) : (
              <div className="divide-y divide-border">
                {top_detections.slice(0, 6).map((det) => (
                  <div key={det.id} className="py-2.5 first:pt-0 last:pb-0 space-y-1">
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-sm font-medium text-foreground leading-snug line-clamp-2">
                        {det.title}
                      </p>
                      <Badge
                        variant="outline"
                        className={cn(
                          "h-5 px-1.5 text-[10px] font-medium capitalize shrink-0",
                          severityBadgeClass(det.severity)
                        )}
                      >
                        {det.severity}
                      </Badge>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2 text-[11px] text-muted-foreground tabular-nums">
                      <span>{formatUtcDateTime(det.timestamp)}</span>
                      {det.channel ? <span className="truncate max-w-[180px]">{det.channel}</span> : null}
                      {det.event_code ? <span>Event {det.event_code}</span> : null}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="bg-card border-border">
          <CardHeader className="pb-3 flex flex-row items-center justify-between gap-2 space-y-0">
            <CardTitle className="text-sm font-medium text-foreground flex items-center gap-2">
              <Activity className="h-4 w-4 text-violet-400" />
              Notable Processes
            </CardTitle>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs"
              onClick={() => onSelectTab("processes")}
            >
              Open Processes
              <ArrowRight className="ml-1 h-3 w-3" />
            </Button>
          </CardHeader>
          <CardContent>
            {notable_processes.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No process inventory synced yet. Open the Processes tab to run a sync.
              </p>
            ) : (
              <div className="divide-y divide-border">
                {notable_processes.slice(0, 6).map((proc) => (
                  <button
                    key={proc.id}
                    type="button"
                    onClick={() => onSelectTab("processes")}
                    className="w-full py-2.5 first:pt-0 last:pb-0 text-left hover:bg-muted/30 rounded px-1 -mx-1 transition-colors space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs font-medium text-foreground">
                        {proc.name}
                      </span>
                      <div className="flex items-center gap-1 shrink-0">
                        {proc.is_lolbin ? (
                          <Badge
                            variant="outline"
                            className="h-4 px-1.5 text-[10px] border-amber-500/40 bg-amber-500/15 text-amber-300"
                          >
                            LOLBin
                          </Badge>
                        ) : null}
                        {proc.detection_count > 0 ? (
                          <Badge
                            variant="outline"
                            className="h-4 px-1.5 text-[10px] border-rose-500/40 bg-rose-500/15 text-rose-300"
                          >
                            {proc.detection_count} det
                          </Badge>
                        ) : null}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                      <span className="tabular-nums">
                        {proc.execution_count.toLocaleString()} runs
                      </span>
                      <span>·</span>
                      <span className="truncate">
                        {proc.sources.slice(0, 3).map(sourceBadgeLabel).join(", ")}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
