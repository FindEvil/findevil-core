"use client";

import dynamic from "next/dynamic";
import { useCallback, useState } from "react";
import Link from "next/link";
import { Briefcase, ChevronRight, Loader2, Server, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { OrganizationStorageUsageCard } from "@/components/OrganizationStorageUsageCard";

const overviewPanelFallback = (
  <div className="flex min-h-[12rem] items-center justify-center rounded-xl border border-border bg-card">
    <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
  </div>
);

const CaseOverviewDetectionFindingsCard = dynamic(
  () =>
    import("@/components/CaseOverviewDetectionFindingsCard").then(
      (mod) => mod.CaseOverviewDetectionFindingsCard
    ),
  { loading: () => overviewPanelFallback }
);

const IncidentTimelineView = dynamic(
  () =>
    import("@/components/IncidentTimelineView").then(
      (mod) => mod.IncidentTimelineView
    ),
  { loading: () => overviewPanelFallback }
);

const OverviewCasesCard = dynamic(
  () =>
    import("@/components/investigation-cases/OverviewCasesCard").then(
      (mod) => mod.OverviewCasesCard
    ),
  { loading: () => <Skeleton className="h-48 w-full rounded-xl" /> }
);
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";
import { resolveHostConnectivityLabel } from "@/lib/edr-connectivity";
import { casesListHref } from "@/lib/investigation-cases-api";
import { hasStorageQuota } from "@/lib/storage-quota";
import { cn } from "@/lib/utils";
import type { OrganizationSystem } from "@/types/OrganizationDetail";

function resolveAgentStatusLabel(system: OrganizationSystem): string {
  return resolveHostConnectivityLabel(system) || "No agent";
}

function getConnectivityStyles(label: string): {
  dotClass: string;
  badgeClass: string;
} {
  const normalized = label.trim().toLowerCase();
  if (normalized === "online") {
    return {
      dotClass: "bg-emerald-500",
      badgeClass:
        "border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
    };
  }
  if (normalized.includes("stale") || normalized.includes("unknown")) {
    return {
      dotClass: "bg-amber-500",
      badgeClass:
        "border-amber-500/25 bg-amber-500/10 text-amber-600 dark:text-amber-400",
    };
  }
  return {
    dotClass: "bg-muted-foreground/50",
    badgeClass: "border-border bg-muted/50 text-muted-foreground",
  };
}

export function OverviewModule() {
  const { organization, orgId } = useOrganizationDetailContext();
  const [findingsSummary, setFindingsSummary] = useState<{
    total: number | null;
    loading: boolean;
  }>({ total: null, loading: true });
  const [casesSummary, setCasesSummary] = useState<{
    total: number | null;
    enabled: boolean;
    loading: boolean;
  }>({ total: null, enabled: true, loading: true });

  const handleFindingsSummary = useCallback(
    (summary: { total: number; loading: boolean }) => {
      setFindingsSummary(summary);
    },
    []
  );

  const handleCasesSummary = useCallback(
    (summary: { total: number; enabled: boolean; loading: boolean }) => {
      setCasesSummary(summary);
    },
    []
  );

  if (!organization) return null;

  const caseName = organization.organization_name_for_es ?? organization.name;
  const systems = organization.systems ?? [];
  const totalSystems = systems.length;
  const onlineAgents = systems.filter(
    (s) => s.agent_status === "online" || resolveAgentStatusLabel(s) === "Online"
  ).length;
  const showStorageKpi = hasStorageQuota(organization.storage_limit_bytes);

  const visibleSystems = systems.slice(0, 6);

  return (
    <div className="space-y-5">
      {/* Tier 1: Top KPI Strip */}
      <div
        className={cn(
          "grid grid-cols-2 gap-3",
          showStorageKpi ? "lg:grid-cols-4" : "lg:grid-cols-3"
        )}
      >
        <Link
          href={`/organization/${orgId}/systems`}
          className="rounded-xl border border-border bg-card px-4 py-3.5 transition-colors hover:bg-accent/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Systems</span>
            <Server className="h-4 w-4 text-muted-foreground/70" />
          </div>
          <p className="mt-1.5 text-2xl font-semibold tabular-nums text-foreground">
            {totalSystems}
          </p>
          <p className="mt-0.5 text-xs text-muted-foreground">
            {onlineAgents} online {onlineAgents === 1 ? "agent" : "agents"}
          </p>
        </Link>

        <Link
          href={`/organization/${orgId}/detections`}
          className="rounded-xl border border-border bg-card px-4 py-3.5 transition-colors hover:bg-accent/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Detection Findings</span>
            <ShieldAlert className="h-4 w-4 text-muted-foreground/70" />
          </div>
          <p className="mt-1.5 text-2xl font-semibold tabular-nums text-foreground">
            {findingsSummary.loading ? "—" : (findingsSummary.total ?? 0)}
          </p>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Matched alerts &amp; events
          </p>
        </Link>

        <Link
          href={
            casesSummary.enabled
              ? casesListHref(orgId)
              : `/organization/${orgId}/settings`
          }
          className="rounded-xl border border-border bg-card px-4 py-3.5 transition-colors hover:bg-accent/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Open Cases</span>
            <Briefcase className="h-4 w-4 text-muted-foreground/70" />
          </div>
          <p className="mt-1.5 text-2xl font-semibold tabular-nums text-foreground">
            {casesSummary.loading
              ? "—"
              : casesSummary.enabled
                ? (casesSummary.total ?? 0)
                : "Off"}
          </p>
          <p className="mt-0.5 text-xs text-muted-foreground">
            {casesSummary.enabled
              ? "Active breach workbench"
              : "Enable AI in settings"}
          </p>
        </Link>

        {showStorageKpi && (
          <OrganizationStorageUsageCard
            usedBytes={organization.storage_used_bytes}
            limitBytes={organization.storage_limit_bytes}
            usedPercent={organization.storage_used_percent}
            storageBackendMode={organization.storage_backend_mode}
            variant="kpi"
          />
        )}
      </div>

      {/* Tier 2: Balanced 12-Column Asymmetric Grid */}
      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
        {/* Left Primary Column */}
        <div className="space-y-5 xl:col-span-8">
          <CaseOverviewDetectionFindingsCard
            caseName={caseName}
            caseId={orgId}
            previewLimit={20}
            onSummaryChange={handleFindingsSummary}
          />
          <IncidentTimelineView
            caseId={orgId}
            caseName={caseName}
            previewLimit={5}
            systems={systems}
          />
        </div>

        {/* Right Context Column */}
        <div className="space-y-5 xl:col-span-4">
          <OverviewCasesCard
            orgId={orgId}
            previewLimit={5}
            onSummaryChange={handleCasesSummary}
          />

          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between border-b border-border px-4 py-3">
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-primary" />
                <h2 className="text-sm font-semibold text-foreground">
                  Systems
                </h2>
                <Badge
                  variant="outline"
                  className="h-5 border-border bg-muted/60 px-1.5 text-xs font-medium tabular-nums text-foreground/85"
                >
                  {totalSystems}
                </Badge>
              </div>
              <Button
                asChild
                variant="ghost"
                size="sm"
                className="h-7 gap-1 text-xs text-muted-foreground hover:text-foreground"
              >
                <Link href={`/organization/${orgId}/systems`}>
                  View all
                  <ChevronRight className="h-3.5 w-3.5" />
                </Link>
              </Button>
            </div>

            {systems.length === 0 ? (
              <div className="px-4 py-6">
                <p className="text-sm text-muted-foreground">
                  No systems in this organization yet.
                </p>
              </div>
            ) : (
              <ul className="divide-y divide-border">
                {visibleSystems.map((system) => {
                  const statusLabel = resolveAgentStatusLabel(system);
                  const { dotClass, badgeClass } =
                    getConnectivityStyles(statusLabel);

                  return (
                    <li key={system.id}>
                      <Link
                        href={`/organization/${orgId}/system/${system.id}`}
                        className="flex items-center justify-between gap-2.5 px-4 py-2.5 transition-colors hover:bg-accent/40"
                      >
                        <div className="flex min-w-0 flex-1 items-center gap-2.5">
                          <span
                            className={cn(
                              "h-2 w-2 shrink-0 rounded-full",
                              dotClass
                            )}
                          />
                          <div className="min-w-0 flex-1">
                            <p className="truncate text-sm font-medium text-foreground">
                              {system.name}
                            </p>
                            {system.ip_address && (
                              <p className="truncate text-xs text-muted-foreground">
                                {system.ip_address}
                              </p>
                            )}
                          </div>
                        </div>
                        <Badge
                          variant="outline"
                          className={cn(
                            "shrink-0 whitespace-nowrap font-normal",
                            badgeClass
                          )}
                        >
                          {statusLabel}
                        </Badge>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            )}

            {systems.length > 6 && (
              <div className="border-t border-border px-4 py-2.5 text-center">
                <Link
                  href={`/organization/${orgId}/systems`}
                  className="text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  View all {systems.length} systems
                </Link>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
