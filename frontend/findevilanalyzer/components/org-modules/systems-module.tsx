"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, Database, Server, Wifi } from "lucide-react";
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
import SystemManagementTable from "@/components/SystemManagementTable";
import { ActiveAcquisitionJobsPanel } from "@/components/acquire/ActiveAcquisitionJobsPanel";
import { AcquireWizard } from "@/components/acquire/AcquireWizard";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";
import { apiFetch } from "@/lib/api-client";
import {
  computeFleetKpis,
  type HostSegment,
} from "@/lib/hosts-table";
import { cn } from "@/lib/utils";
import type {
  HostSummaryMetrics,
  OrganizationHostsSummaryResponse,
  OrganizationSystem,
} from "@/types/OrganizationDetail";
import { toast } from "react-hot-toast";

export function SystemsModule() {
  const { organization, orgId, refetch } = useOrganizationDetailContext();
  const [acquiringSystemIds, setAcquiringSystemIds] = useState<number[]>([]);
  const [deleteConfirmSystemId, setDeleteConfirmSystemId] = useState<
    number | null
  >(null);
  const [deletingSystemId, setDeletingSystemId] = useState<number | null>(null);
  const [segment, setSegment] = useState<HostSegment>("all");

  // Batched host summary (findings, tags, parse counts, latest acquisition).
  const [summaryById, setSummaryById] = useState<Record<string, HostSummaryMetrics>>({});
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [esAvailable, setEsAvailable] = useState(true);
  const [summaryRefreshKey, setSummaryRefreshKey] = useState(0);

  // Per-host / empty-state AcquireWizard launcher.
  const [wizardState, setWizardState] = useState<{
    open: boolean;
    systemId?: number;
    systemOs?: string;
    offlineToSystem?: boolean;
  }>({ open: false });

  const organizationId = organization?.id;

  useEffect(() => {
    if (!organizationId) return;
    const controller = new AbortController();
    let cancelled = false;
    setSummaryLoading(true);

    void (async () => {
      try {
        const res = await apiFetch(
          `/api/organizations/${organizationId}/hosts-summary/`,
          { signal: controller.signal }
        );
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as OrganizationHostsSummaryResponse;
        if (cancelled) return;
        setSummaryById(data.hosts && typeof data.hosts === "object" ? data.hosts : {});
        setEsAvailable(data.es_available !== false);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        // Graceful degradation: table still renders from OrganizationDetail.systems.
        if (!cancelled) {
          setEsAvailable(false);
        }
      } finally {
        if (!cancelled) {
          setSummaryLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [organizationId, summaryRefreshKey]);

  const acquiringSet = useMemo(
    () => new Set(acquiringSystemIds),
    [acquiringSystemIds]
  );

  const kpis = useMemo(
    () => computeFleetKpis(organization?.systems ?? [], acquiringSet, summaryById),
    [organization?.systems, acquiringSet, summaryById]
  );

  const handleJobsChange = useCallback((ids: number[]) => {
    setAcquiringSystemIds((prev) => {
      if (prev.length === ids.length && prev.every((v, i) => v === ids[i])) {
        return prev;
      }
      return ids;
    });
  }, []);

  const handleDeleteSystem = useCallback((systemId: number) => {
    setDeleteConfirmSystemId(systemId);
  }, []);

  const confirmDeleteSystem = async () => {
    const systemId = deleteConfirmSystemId;
    if (systemId == null) return;
    setDeleteConfirmSystemId(null);
    setDeletingSystemId(systemId);
    try {
      const response = await apiFetch(`/api/systems/${systemId}/`, {
        method: "DELETE",
      });
      if (!response.ok) throw new Error("Failed to delete host");
      await refetch();
      setSummaryRefreshKey((k) => k + 1);
      toast.success("Host deleted successfully");
    } catch (error) {
      console.error("Error deleting host:", error);
      toast.error("Failed to delete host. Please try again.");
    } finally {
      setDeletingSystemId(null);
    }
  };

  const handleAcquireHost = useCallback(
    (system: OrganizationSystem, mode: "edr" | "offline") => {
      setWizardState({
        open: true,
        systemId: system.id,
        systemOs: system.os,
        offlineToSystem: mode === "offline",
      });
    },
    []
  );

  const handleOpenAcquire = useCallback(() => {
    setWizardState({ open: true });
  }, []);

  if (!organization) return null;

  const roleSummaryParts: string[] = [];
  if (kpis.domainControllers > 0) {
    roleSummaryParts.push(
      `${kpis.domainControllers} ${kpis.domainControllers === 1 ? "DC" : "DCs"}`
    );
  }
  roleSummaryParts.push(
    `${kpis.servers} ${kpis.servers === 1 ? "Server" : "Servers"}`
  );
  roleSummaryParts.push(`${kpis.workstations} WS`);

  const evidenceSubtitle =
    kpis.total === 0
      ? "No hosts yet"
      : kpis.totalParsedFiles > 0
        ? `${kpis.totalParsedFiles.toLocaleString()} parsed ${kpis.totalParsedFiles === 1 ? "file" : "files"}`
        : `${Math.round((kpis.evidenceReady / kpis.total) * 100)}% collected`;

  const attentionSubtitleParts: string[] = [];
  if (kpis.activeCount > 0) attentionSubtitleParts.push(`${kpis.activeCount} active`);
  if (kpis.errorCount > 0) {
    attentionSubtitleParts.push(
      `${kpis.errorCount} ${kpis.errorCount === 1 ? "host w/ errors" : "hosts w/ errors"}`
    );
  }
  if (kpis.hostsWithFindings > 0) {
    attentionSubtitleParts.push(
      `${kpis.totalFindings.toLocaleString()} ${kpis.totalFindings === 1 ? "finding" : "findings"}`
    );
  }
  const attentionSubtitle =
    attentionSubtitleParts.length > 0
      ? attentionSubtitleParts.join(" · ")
      : "No active issues";

  const agentSubtitle =
    kpis.edrManaged > 0
      ? `${kpis.edrManaged} EDR · ${kpis.unmanaged} unmanaged`
      : `${kpis.unmanaged} unmanaged`;

  const kpiCards: Array<{
    id: HostSegment;
    label: string;
    value: number;
    subtitle: string;
    icon: React.ReactNode;
    accentClass?: string;
    valueClass?: string;
  }> = [
    {
      id: "all",
      label: "Total Hosts",
      value: kpis.total,
      subtitle: roleSummaryParts.join(" · "),
      icon: <Server className="h-4 w-4 text-muted-foreground/70" />,
    },
    {
      id: "evidence",
      label: "Evidence Ready",
      value: kpis.evidenceReady,
      subtitle: evidenceSubtitle,
      icon: <Database className="h-4 w-4 text-emerald-500/80" />,
    },
    {
      id: "attention",
      label: "Attention Needed",
      value: kpis.attentionNeeded,
      subtitle: attentionSubtitle,
      icon:
        kpis.errorCount > 0 ? (
          <AlertTriangle className="h-4 w-4 text-rose-500/80" />
        ) : kpis.activeCount > 0 ? (
          <Activity className="h-4 w-4 text-amber-500/80" />
        ) : (
          <AlertTriangle className="h-4 w-4 text-muted-foreground/70" />
        ),
      valueClass:
        kpis.errorCount > 0
          ? "text-rose-500 dark:text-rose-400"
          : kpis.activeCount > 0
            ? "text-amber-600 dark:text-amber-400"
            : undefined,
    },
    {
      id: "online",
      label: "Live Agents",
      value: kpis.onlineAgents,
      subtitle: agentSubtitle,
      icon: <Wifi className="h-4 w-4 text-emerald-500/80" />,
    },
  ];

  const hostToDelete = organization.systems.find(
    (s) => s.id === deleteConfirmSystemId
  );

  return (
    <div className="space-y-4">
      {/* Tier 1: Clickable Fleet KPI Strip (matches OverviewModule design) */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {kpiCards.map((card) => {
          const isActive = segment === card.id;
          return (
            <button
              key={card.id}
              type="button"
              onClick={() => setSegment(card.id)}
              aria-pressed={isActive}
              className={cn(
                "rounded-xl border bg-card px-4 py-3.5 text-left transition-colors hover:bg-accent/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                isActive
                  ? "border-primary/60 ring-1 ring-primary/40"
                  : "border-border"
              )}
            >
              <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                <span>{card.label}</span>
                {card.icon}
              </div>
              <p
                className={cn(
                  "mt-1.5 text-2xl font-semibold tabular-nums text-foreground",
                  card.valueClass
                )}
              >
                {card.value}
              </p>
              <p className="mt-0.5 truncate text-xs text-muted-foreground">
                {card.subtitle}
              </p>
            </button>
          );
        })}
      </div>

      <ActiveAcquisitionJobsPanel
        organizationId={organization.id}
        onJobsChange={handleJobsChange}
      />

      {/* Tier 2: Single-Surface Hosts Workbench */}
      <SystemManagementTable
        systems={organization.systems}
        segment={segment}
        onSegmentChange={setSegment}
        summaryById={summaryById}
        summaryLoading={summaryLoading}
        esAvailable={esAvailable}
        onDeleteSystem={handleDeleteSystem}
        deletingSystemId={deletingSystemId}
        caseId={orgId}
        acquiringSystemIds={acquiringSystemIds}
        onAcquireHost={handleAcquireHost}
        onOpenAcquire={handleOpenAcquire}
      />

      <AcquireWizard
        open={wizardState.open}
        onOpenChange={(open) =>
          setWizardState((prev) => (open ? prev : { open: false }))
        }
        organizationId={organization.id}
        preselectedSystemId={wizardState.systemId}
        preselectedSystemOs={wizardState.systemOs}
        addOfflineEvidenceToSystem={Boolean(wizardState.offlineToSystem)}
        onComplete={() => {
          void refetch();
          setSummaryRefreshKey((k) => k + 1);
        }}
      />

      <AlertDialog
        open={deleteConfirmSystemId !== null}
        onOpenChange={(open) => !open && setDeleteConfirmSystemId(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete host?</AlertDialogTitle>
            <AlertDialogDescription>
              Are you sure you want to delete the host &quot;
              {hostToDelete?.hostname || hostToDelete?.name || "this host"}
              &quot; and its collected forensic records? This action cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={confirmDeleteSystem}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
