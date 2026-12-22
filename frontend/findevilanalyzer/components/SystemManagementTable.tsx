"use client";

import React, { useState, useEffect, useRef, useMemo } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Sheet, SheetContent } from "@/components/ui/sheet";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import {
  Apple,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ArrowUpRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  FileDown,
  HardDrive,
  History,
  Laptop,
  Loader2,
  Monitor,
  MoreHorizontal,
  Search,
  Server,
  Shield,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import SystemInfoSidebar from "./SystemInfoSidebar";
import { AskAssistantButton } from "@/forensics-ai/components/investigation-assistant/AskAssistantButton";
import { cn } from "@/lib/utils";
import {
  formatEdrLastSeen,
  formatEdrLastSeenCompact,
  isEdrManagedSystem,
} from "@/lib/edr-system";
import { resolveHostConnectivityLabel } from "@/lib/edr-connectivity";
import { friendlyHostSource } from "@/lib/host-source-label";
import { getPreviousHostnames } from "@/lib/hostname-history";
import { orgSearchHref } from "@/lib/org-search-href";
import {
  buildHostsCsv,
  computeFleetKpis,
  filterHosts,
  resolveHostDisplayName,
  resolveHostLastSeenIso,
  resolveHostOsInfo,
  resolveHostRole,
  resolveHostRoleLabel,
  resolveHostSearchName,
  resolveHostValidIps,
  resolveHostVendorLabel,
  selectHostRange,
  severityLabel,
  sortHosts,
  toggleHostSelection,
  type HostAgentFacet,
  type HostOsFamily,
  type HostRole,
  type HostSegment,
  type HostSortDir,
  type HostSortKey,
} from "@/lib/hosts-table";
import type {
  HostSummaryMetrics,
  OrganizationSystem,
} from "@/types/OrganizationDetail";

interface SystemManagementTableProps {
  systems: OrganizationSystem[];
  /** Controlled segment filter from Fleet KPI strip. */
  segment?: HostSegment;
  onSegmentChange?: (segment: HostSegment) => void;
  /** Optional initial search query (for backward compatibility). */
  searchQuery?: string;
  /** Batched per-host summary data from GET /api/organizations/<id>/hosts-summary/. */
  summaryById?: Record<string, HostSummaryMetrics>;
  summaryLoading?: boolean;
  esAvailable?: boolean;
  onDeleteSystem: (systemId: number) => void;
  deletingSystemId?: number | null;
  /** Organization ID used for Search and full workbench deep-links. */
  caseId?: string;
  /** Pauses polling while a file upload runs. */
  onUploadStateChange?: (uploading: boolean) => void;
  /** Host IDs with active EDR acquisition jobs. */
  acquiringSystemIds?: number[];
  /** Launch AcquireWizard scoped to one host. */
  onAcquireHost?: (system: OrganizationSystem, mode: "edr" | "offline") => void;
  /** Launch AcquireWizard for the org (empty state CTA). */
  onOpenAcquire?: () => void;
}

const DEFAULT_PAGE_SIZE = 25;

function connectivityStyles(label: string): {
  dotClass: string;
  textClass: string;
} {
  const normalized = label.trim().toLowerCase();
  if (normalized === "online") {
    return {
      dotClass: "bg-emerald-500",
      textClass: "text-emerald-600 dark:text-emerald-400",
    };
  }
  if (normalized.includes("stale")) {
    return {
      dotClass: "bg-amber-500",
      textClass: "text-amber-600 dark:text-amber-400",
    };
  }
  return {
    dotClass: "bg-muted-foreground/50",
    textClass: "text-muted-foreground",
  };
}

function severityBadgeClass(severityId: number | null | undefined): string {
  if (severityId != null && severityId >= 4) {
    return "border-rose-500/35 bg-rose-500/10 text-rose-600 dark:text-rose-400";
  }
  if (severityId === 3) {
    return "border-amber-500/35 bg-amber-500/10 text-amber-600 dark:text-amber-400";
  }
  return "border-border bg-muted/60 text-muted-foreground";
}

function IpListPopover({ ips }: { ips: string[] }) {
  const [copiedIp, setCopiedIp] = useState<string | null>(null);

  if (ips.length === 0) {
    return <span className="text-muted-foreground">—</span>;
  }

  const handleCopy = async (ip: string, e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(ip);
      setCopiedIp(ip);
      window.setTimeout(() => setCopiedIp(null), 1200);
    } catch {
      setCopiedIp(null);
    }
  };

  return (
    <div className="flex items-center gap-1.5">
      <span className="font-mono text-xs tabular-nums text-foreground">
        {ips[0]}
      </span>
      {ips.length > 1 ? (
        <Popover>
          <PopoverTrigger asChild>
            <button
              type="button"
              onClick={(e) => e.stopPropagation()}
              className="inline-flex items-center rounded border border-border bg-muted/60 px-1.5 py-0.5 text-[10px] font-medium tabular-nums text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
              aria-label={`Show all ${ips.length} IP addresses`}
            >
              +{ips.length - 1}
            </button>
          </PopoverTrigger>
          <PopoverContent
            align="start"
            className="w-60 p-2"
            onClick={(e) => e.stopPropagation()}
          >
            <p className="mb-1.5 px-1 text-[11px] font-medium text-muted-foreground">
              All IP addresses ({ips.length})
            </p>
            <ul className="space-y-0.5">
              {ips.map((ip) => (
                <li
                  key={ip}
                  className="flex items-center justify-between gap-2 rounded px-1.5 py-1 hover:bg-muted/60"
                >
                  <span className="font-mono text-xs tabular-nums text-foreground">
                    {ip}
                  </span>
                  <button
                    type="button"
                    onClick={(e) => void handleCopy(ip, e)}
                    className="rounded p-0.5 text-muted-foreground hover:text-foreground"
                    aria-label={`Copy ${ip}`}
                  >
                    {copiedIp === ip ? (
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                </li>
              ))}
            </ul>
          </PopoverContent>
        </Popover>
      ) : null}
    </div>
  );
}

function SortableHead({
  label,
  sortKey,
  activeKey,
  sortDir,
  onSort,
  className,
}: {
  label: string;
  sortKey: HostSortKey;
  activeKey: HostSortKey;
  sortDir: HostSortDir;
  onSort: (key: HostSortKey) => void;
  className?: string;
}) {
  const isActive = activeKey === sortKey;
  return (
    <TableHead
      className={cn(
        "h-10 whitespace-nowrap text-[11px] font-medium uppercase tracking-wider text-muted-foreground",
        className
      )}
    >
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className={cn(
          "inline-flex items-center gap-1 uppercase tracking-wider transition-colors hover:text-foreground",
          isActive && "text-foreground"
        )}
      >
        <span>{label}</span>
        {isActive ? (
          sortDir === "asc" ? (
            <ArrowUp className="h-3 w-3" />
          ) : (
            <ArrowDown className="h-3 w-3" />
          )
        ) : (
          <ArrowUpDown className="h-3 w-3 opacity-50" />
        )}
      </button>
    </TableHead>
  );
}

function triggerCsvDownload(filename: string, csv: string) {
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

const SystemManagementTable: React.FC<SystemManagementTableProps> = ({
  systems,
  segment: controlledSegment,
  onSegmentChange,
  searchQuery: externalSearchQuery = "",
  summaryById = {},
  summaryLoading = false,
  esAvailable = true,
  onDeleteSystem,
  deletingSystemId = null,
  caseId,
  onUploadStateChange,
  acquiringSystemIds = [],
  onAcquireHost,
  onOpenAcquire,
}) => {
  const router = useRouter();
  const [selectedSystemId, setSelectedSystemId] = useState<number | null>(null);
  const [acquisitionDetailOpen, setAcquisitionDetailOpen] = useState(false);
  const [selectedSystems, setSelectedSystems] = useState<number[]>([]);
  const [selectionAnchorId, setSelectionAnchorId] = useState<number | null>(null);
  const [internalSegment, setInternalSegment] = useState<HostSegment>("all");
  const [localQuery, setLocalQuery] = useState(externalSearchQuery);
  const [osFilter, setOsFilter] = useState<"all" | HostOsFamily>("all");
  const [roleFilter, setRoleFilter] = useState<"all" | HostRole>("all");
  const [agentFilter, setAgentFilter] = useState<HostAgentFacet>("all");
  const [sortKey, setSortKey] = useState<HostSortKey>("triage");
  const [sortDir, setSortDir] = useState<HostSortDir>("desc");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);

  const segment = controlledSegment ?? internalSegment;
  const setSegment = onSegmentChange ?? setInternalSegment;

  const acquiringSet = useMemo(
    () => new Set(acquiringSystemIds),
    [acquiringSystemIds]
  );

  const kpis = useMemo(
    () => computeFleetKpis(systems, acquiringSet, summaryById),
    [systems, acquiringSet, summaryById]
  );

  const filteredSystems = useMemo(
    () =>
      filterHosts(
        systems,
        {
          segment,
          query: localQuery,
          osFamily: osFilter,
          role: roleFilter,
          agent: agentFilter,
        },
        acquiringSet,
        summaryById
      ),
    [systems, segment, localQuery, osFilter, roleFilter, agentFilter, acquiringSet, summaryById]
  );

  const sortedSystems = useMemo(
    () => sortHosts(filteredSystems, sortKey, sortDir, acquiringSet, summaryById),
    [filteredSystems, sortKey, sortDir, acquiringSet, summaryById]
  );

  const totalPages = Math.max(1, Math.ceil(sortedSystems.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedSystems = useMemo(
    () => sortedSystems.slice((safePage - 1) * pageSize, safePage * pageSize),
    [sortedSystems, safePage, pageSize]
  );

  // Reset to page 1 when filters or sort change.
  useEffect(() => {
    setPage(1);
  }, [segment, localQuery, osFilter, roleFilter, agentFilter, sortKey, sortDir, pageSize]);

  // Drop selected IDs that are no longer in the org list.
  useEffect(() => {
    const validIds = new Set(systems.map((s) => s.id));
    setSelectedSystems((prev) => prev.filter((id) => validIds.has(id)));
  }, [systems]);

  const selectedSystemIdRef = useRef<number | null>(null);
  selectedSystemIdRef.current = selectedSystemId;
  const selectedSystemsRef = useRef<number[]>([]);
  selectedSystemsRef.current = selectedSystems;
  const selectionAnchorIdRef = useRef<number | null>(null);
  selectionAnchorIdRef.current = selectionAnchorId;
  const cursorIdRef = useRef<number | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (pagedSystems.length === 0) return;
      const target = e.target as Node;
      if (
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        (target instanceof HTMLElement &&
          (target.isContentEditable || target.getAttribute("role") === "combobox"))
      ) {
        return;
      }

      const key = e.key;
      const orderedIds = pagedSystems.map((s) => s.id);

      // Escape clears multi-selection when active (before drawer closes).
      if (key === "Escape" && selectedSystemsRef.current.length > 0) {
        e.preventDefault();
        setSelectedSystems([]);
        return;
      }

      // Cmd/Ctrl+A selects all visible rows.
      if ((e.metaKey || e.ctrlKey) && key.toLowerCase() === "a") {
        e.preventDefault();
        setSelectedSystems(orderedIds);
        if (selectionAnchorIdRef.current == null && orderedIds.length > 0) {
          setSelectionAnchorId(orderedIds[0]);
        }
        return;
      }

      // Space toggles current row in multi-select when not focused on an interactive control.
      if (
        key === " " &&
        selectedSystemIdRef.current != null &&
        !(
          target instanceof HTMLElement &&
          target.closest("button, a, [role='menuitem'], [role='option'], [role='tab']")
        )
      ) {
        e.preventDefault();
        const id = selectedSystemIdRef.current;
        setSelectedSystems((prev) => toggleHostSelection(prev, id));
        setSelectionAnchorId(id);
        cursorIdRef.current = id;
        return;
      }

      if (key !== "ArrowDown" && key !== "ArrowUp") return;
      e.preventDefault();

      const currentCursor = cursorIdRef.current ?? selectedSystemIdRef.current;
      const idx = orderedIds.indexOf(currentCursor ?? -1);
      const nextIdx =
        key === "ArrowDown"
          ? idx < 0
            ? 0
            : Math.min(idx + 1, orderedIds.length - 1)
          : idx <= 0
            ? orderedIds.length - 1
            : idx - 1;
      const nextId = orderedIds[nextIdx];
      cursorIdRef.current = nextId;

      if (e.shiftKey) {
        const anchor = selectionAnchorIdRef.current ?? currentCursor ?? nextId;
        if (selectionAnchorIdRef.current == null) {
          setSelectionAnchorId(anchor);
        }
        setSelectedSystems((prev) =>
          selectHostRange(orderedIds, anchor, nextId, prev, e.metaKey || e.ctrlKey)
        );
      } else {
        setSelectedSystemId(nextId);
        setSelectionAnchorId(nextId);
      }
    };
    document.addEventListener("keydown", onKeyDown, true);
    return () => document.removeEventListener("keydown", onKeyDown, true);
  }, [pagedSystems]);

  const handleSort = (key: HostSortKey) => {
    if (sortKey === key) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir(key === "host" || key === "os" ? "asc" : "desc");
    }
  };

  const hasActiveFilters =
    segment !== "all" ||
    localQuery.trim().length > 0 ||
    osFilter !== "all" ||
    roleFilter !== "all" ||
    agentFilter !== "all";

  const resetFilters = () => {
    setSegment("all");
    setLocalQuery("");
    setOsFilter("all");
    setRoleFilter("all");
    setAgentFilter("all");
  };

  const handleRowClick = (systemId: number, e: React.MouseEvent<HTMLTableRowElement>) => {
    const orderedIds = pagedSystems.map((s) => s.id);
    if (e.shiftKey) {
      window.getSelection()?.removeAllRanges();
      const anchor = selectionAnchorId ?? selectedSystemId ?? systemId;
      if (selectionAnchorId == null) {
        setSelectionAnchorId(anchor);
      }
      setSelectedSystems((prev) =>
        selectHostRange(orderedIds, anchor, systemId, prev, e.metaKey || e.ctrlKey)
      );
      cursorIdRef.current = systemId;
      return;
    }

    if (e.metaKey || e.ctrlKey) {
      setSelectedSystems((prev) => toggleHostSelection(prev, systemId));
      setSelectionAnchorId(systemId);
      cursorIdRef.current = systemId;
      return;
    }

    // Plain click opens the Quick-Inspect Drawer and resets multi-selection.
    if (selectedSystems.length > 0) {
      setSelectedSystems([]);
    }
    setSelectedSystemId(systemId);
    setSelectionAnchorId(systemId);
    cursorIdRef.current = systemId;
  };

  const handleToggleHostSelection = (systemId: number) => {
    setSelectedSystems((prev) => toggleHostSelection(prev, systemId));
    setSelectionAnchorId(systemId);
    cursorIdRef.current = systemId;
  };

  const allVisibleSelected =
    pagedSystems.length > 0 &&
    pagedSystems.every((s) => selectedSystems.includes(s.id));

  const handleSelectAllVisible = () => {
    if (allVisibleSelected) {
      const visibleIds = new Set(pagedSystems.map((s) => s.id));
      setSelectedSystems((prev) => prev.filter((id) => !visibleIds.has(id)));
    } else {
      const merged = new Set([
        ...selectedSystems,
        ...pagedSystems.map((s) => s.id),
      ]);
      setSelectedSystems(Array.from(merged));
    }
  };

  const selectedHostObjects = useMemo(
    () => systems.filter((s) => selectedSystems.includes(s.id)),
    [systems, selectedSystems]
  );

  const handleSearchSelected = () => {
    if (!caseId || selectedHostObjects.length === 0) return;
    const hostNames = selectedHostObjects
      .map(resolveHostSearchName)
      .filter(Boolean);
    router.push(orgSearchHref(caseId, { hosts: hostNames }));
  };

  const handleExportCsv = (subset: OrganizationSystem[], label: string) => {
    const csv = buildHostsCsv(subset, acquiringSet, summaryById);
    const stamp = new Date().toISOString().slice(0, 10);
    triggerCsvDownload(`hosts-${label}-${stamp}.csv`, csv);
  };

  const segmentTabs: Array<{ id: HostSegment; label: string; count: number }> = [
    { id: "all", label: "All", count: kpis.total },
    { id: "evidence", label: "With evidence", count: kpis.evidenceReady },
    { id: "online", label: "Online", count: kpis.onlineAgents },
    { id: "attention", label: "Needs attention", count: kpis.attentionNeeded },
  ];

  const renderRoleIcon = (role: HostRole | null) => {
    if (role === "dc") {
      return <Shield className="h-4 w-4 shrink-0 text-amber-500" aria-hidden />;
    }
    if (role === "server") {
      return <Server className="h-4 w-4 shrink-0 text-violet-400" aria-hidden />;
    }
    return <Laptop className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />;
  };

  const renderOsCell = (system: OrganizationSystem) => {
    const info = resolveHostOsInfo(system);
    if (info.family === "unknown") {
      return <span className="text-muted-foreground">—</span>;
    }
    const icon =
      info.family === "windows" ? (
        <Monitor className="h-3.5 w-3.5 shrink-0 text-blue-500" aria-hidden />
      ) : info.family === "macos" ? (
        <Apple className="h-3.5 w-3.5 shrink-0 text-muted-foreground" aria-hidden />
      ) : info.family === "linux" ? (
        <Terminal className="h-3.5 w-3.5 shrink-0 text-orange-500" aria-hidden />
      ) : (
        <Monitor className="h-3.5 w-3.5 shrink-0 text-muted-foreground" aria-hidden />
      );

    return (
      <div className="min-w-0 max-w-[13rem]" title={info.fullLabel}>
        <div className="flex items-center gap-1.5">
          {icon}
          <span className="truncate text-sm text-foreground">{info.label}</span>
        </div>
        {info.versionDetail ? (
          <p className="mt-0.5 truncate pl-5 font-mono text-[11px] text-muted-foreground">
            {info.versionDetail}
          </p>
        ) : null}
      </div>
    );
  };

  const renderSignalsCell = (system: OrganizationSystem) => {
    if (summaryLoading) {
      return <Skeleton className="h-5 w-14 rounded" />;
    }
    const summary = summaryById[String(system.id)];
    if (!summary) {
      return <span className="text-muted-foreground">—</span>;
    }

    const hasFindings = summary.findings_count > 0;
    const hasTags = summary.malicious_tags > 0 || summary.suspicious_tags > 0;

    if (!hasFindings && !hasTags) {
      return (
        <span
          className="text-xs text-muted-foreground"
          title={!esAvailable ? "Detection index unavailable" : "No findings or triage tags"}
        >
          {!esAvailable ? "ES offline" : "—"}
        </span>
      );
    }

    const sev = severityLabel(summary.highest_severity_id);

    return (
      <div className="flex flex-wrap items-center gap-1">
        {hasFindings && caseId ? (
          <Link
            href={`/organization/${caseId}/detections`}
            onClick={(e) => e.stopPropagation()}
            title={`${summary.findings_count.toLocaleString()} detection findings (highest: ${sev})`}
          >
            <Badge
              variant="outline"
              className={cn(
                "whitespace-nowrap px-1.5 py-0 text-[11px] font-medium tabular-nums hover:opacity-80",
                severityBadgeClass(summary.highest_severity_id)
              )}
            >
              {summary.findings_count.toLocaleString()} {sev}
            </Badge>
          </Link>
        ) : null}
        {summary.malicious_tags > 0 ? (
          <Badge
            variant="outline"
            className="border-rose-500/35 bg-rose-500/10 px-1.5 py-0 text-[10px] font-semibold tabular-nums text-rose-600 dark:text-rose-400"
            title={`${summary.malicious_tags} malicious-tagged records`}
          >
            {summary.malicious_tags}M
          </Badge>
        ) : null}
        {summary.suspicious_tags > 0 ? (
          <Badge
            variant="outline"
            className="border-amber-500/35 bg-amber-500/10 px-1.5 py-0 text-[10px] font-semibold tabular-nums text-amber-600 dark:text-amber-400"
            title={`${summary.suspicious_tags} suspicious-tagged records`}
          >
            {summary.suspicious_tags}S
          </Badge>
        ) : null}
      </div>
    );
  };

  const renderAgentCell = (system: OrganizationSystem) => {
    if (acquiringSet.has(system.id)) {
      return (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-amber-500" aria-hidden />
            <span className="whitespace-nowrap text-xs font-medium text-amber-600 dark:text-amber-400">
              Acquiring…
            </span>
          </div>
          <p className="mt-0.5 truncate pl-5 text-[11px] text-muted-foreground">
            Collection running
          </p>
        </div>
      );
    }

    const rawLabel = resolveHostConnectivityLabel(system);
    const label = rawLabel || "Unmanaged";
    const { dotClass, textClass } = connectivityStyles(label);
    const vendor = resolveHostVendorLabel(system);
    const lastSeenIso = resolveHostLastSeenIso(system);
    const sourceLabel = friendlyHostSource(
      system.system_info_source,
      vendor
    );
    const secondaryText = lastSeenIso
      ? formatEdrLastSeenCompact(lastSeenIso)
      : sourceLabel !== "—"
        ? sourceLabel
        : "No telemetry";

    return (
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <span className={cn("h-2 w-2 shrink-0 rounded-full", dotClass)} aria-hidden />
          <span className={cn("whitespace-nowrap text-xs font-medium", textClass)}>
            {label}
          </span>
          {vendor ? (
            <span className="rounded border border-border bg-muted/60 px-1 py-0 text-[10px] text-muted-foreground">
              {vendor}
            </span>
          ) : null}
        </div>
        <p
          className="mt-0.5 truncate pl-3.5 text-[11px] text-muted-foreground"
          title={lastSeenIso ? formatEdrLastSeen(lastSeenIso) : undefined}
        >
          {secondaryText}
        </p>
      </div>
    );
  };

  const startRow = sortedSystems.length === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const endRow = Math.min(sortedSystems.length, safePage * pageSize);

  return (
    <TooltipProvider delayDuration={250}>
      <div className="overflow-hidden rounded-xl border border-border bg-card">
        {/* Toolbar */}
        <div className="flex flex-col gap-3 border-b border-border px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div
              className="flex flex-wrap items-center gap-1"
              role="tablist"
              aria-label="Host views"
            >
              {segmentTabs.map((tab) => {
                const isActive = segment === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    onClick={() => setSegment(tab.id)}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors",
                      isActive
                        ? "bg-muted text-foreground"
                        : "text-muted-foreground hover:bg-muted/50 hover:text-foreground"
                    )}
                  >
                    <span>{tab.label}</span>
                    <span className="rounded bg-background/80 px-1.5 py-0.5 text-[10px] tabular-nums text-muted-foreground">
                      {tab.count}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-2">
              {sortKey !== "triage" ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-8 text-xs text-muted-foreground"
                  onClick={() => {
                    setSortKey("triage");
                    setSortDir("desc");
                  }}
                >
                  Triage sort
                </Button>
              ) : null}
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 gap-1.5 text-xs"
                disabled={sortedSystems.length === 0}
                onClick={() => handleExportCsv(sortedSystems, "filtered")}
              >
                <FileDown className="h-3.5 w-3.5" />
                Export CSV
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[15rem] flex-1 max-w-md">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                type="search"
                placeholder="Search host, IP, domain, OS..."
                value={localQuery}
                onChange={(e) => setLocalQuery(e.target.value)}
                className="h-8 pl-8 text-xs"
                aria-label="Search hosts"
              />
            </div>

            <Select
              value={osFilter}
              onValueChange={(v) => setOsFilter(v as "all" | HostOsFamily)}
            >
              <SelectTrigger className="h-8 w-[120px] text-xs" aria-label="Filter by OS">
                <SelectValue placeholder="OS" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All OS</SelectItem>
                <SelectItem value="windows">Windows</SelectItem>
                <SelectItem value="linux">Linux</SelectItem>
                <SelectItem value="macos">macOS</SelectItem>
              </SelectContent>
            </Select>

            <Select
              value={roleFilter}
              onValueChange={(v) => setRoleFilter(v as "all" | HostRole)}
            >
              <SelectTrigger className="h-8 w-[132px] text-xs" aria-label="Filter by role">
                <SelectValue placeholder="Role" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All roles</SelectItem>
                <SelectItem value="dc">Domain Controller</SelectItem>
                <SelectItem value="server">Server</SelectItem>
                <SelectItem value="workstation">Workstation</SelectItem>
              </SelectContent>
            </Select>

            <Select
              value={agentFilter}
              onValueChange={(v) => setAgentFilter(v as HostAgentFacet)}
            >
              <SelectTrigger className="h-8 w-[136px] text-xs" aria-label="Filter by agent status">
                <SelectValue placeholder="Agent" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All agents</SelectItem>
                <SelectItem value="online">Online</SelectItem>
                <SelectItem value="stale">Stale sync</SelectItem>
                <SelectItem value="offline">Offline</SelectItem>
                <SelectItem value="unmanaged">Unmanaged</SelectItem>
              </SelectContent>
            </Select>

            {hasActiveFilters ? (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-8 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
                onClick={resetFilters}
              >
                <X className="h-3.5 w-3.5" />
                Reset filters
              </Button>
            ) : null}
          </div>
        </div>

        {/* Contextual Bulk Action Bar (real working actions only) */}
        {selectedSystems.length > 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-primary/20 bg-primary/5 px-4 py-2">
            <div className="flex items-center gap-2 text-xs font-medium text-foreground">
              <span className="tabular-nums">
                {selectedSystems.length} selected
              </span>
              {!allVisibleSelected ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
                  onClick={handleSelectAllVisible}
                >
                  Select all visible
                </Button>
              ) : null}
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
                onClick={() => setSelectedSystems([])}
              >
                Clear
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {caseId ? (
                <Button
                  type="button"
                  size="sm"
                  variant="default"
                  className="h-7 gap-1.5 text-xs"
                  onClick={handleSearchSelected}
                >
                  <Search className="h-3.5 w-3.5" />
                  Search selected
                </Button>
              ) : null}
              <AskAssistantButton
                size="sm"
                className="h-7 text-xs"
                selection={{
                  module: "systems",
                  systemIds: selectedSystems,
                  attachments: selectedHostObjects.map((s) => ({
                    kind: "system",
                    id: String(s.id),
                    label: resolveHostDisplayName(s),
                    subtitle: [s.os_display_name || s.os, s.domain]
                      .filter(Boolean)
                      .join(" · ") || "Host",
                  })),
                }}
              />
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 gap-1.5 text-xs"
                onClick={() => handleExportCsv(selectedHostObjects, "selected")}
              >
                <FileDown className="h-3.5 w-3.5" />
                Export CSV
              </Button>
            </div>
          </div>
        ) : null}

        {/* Data Table or Empty States */}
        {systems.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
            <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-full border border-border bg-muted/40">
              <Server className="h-5 w-5 text-muted-foreground" />
            </div>
            <h3 className="text-sm font-semibold text-foreground">
              No hosts in this organization yet
            </h3>
            <p className="mt-1 max-w-sm text-xs text-muted-foreground">
              Upload offline forensic collection packages or connect an EDR integration to sync hosts and begin triage.
            </p>
            {onOpenAcquire ? (
              <Button
                type="button"
                size="sm"
                className="mt-4 gap-1.5"
                onClick={onOpenAcquire}
              >
                <Download className="h-4 w-4" />
                Acquire evidence
              </Button>
            ) : null}
          </div>
        ) : sortedSystems.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
            <p className="text-sm font-medium text-foreground">
              No hosts match your current filters
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              Try adjusting your search query, view tab, or facet filters.
            </p>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="mt-3"
              onClick={resetFilters}
            >
              Clear filters
            </Button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="border-border hover:bg-transparent">
                  <SortableHead
                    label="Host"
                    sortKey="host"
                    activeKey={sortKey}
                    sortDir={sortDir}
                    onSort={handleSort}
                  />
                  <SortableHead
                    label="Signals"
                    sortKey="signals"
                    activeKey={sortKey}
                    sortDir={sortDir}
                    onSort={handleSort}
                  />
                  <SortableHead
                    label="OS"
                    sortKey="os"
                    activeKey={sortKey}
                    sortDir={sortDir}
                    onSort={handleSort}
                  />
                  <TableHead className="h-10 whitespace-nowrap text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Network
                  </TableHead>
                  <SortableHead
                    label="Agent & Last Seen"
                    sortKey="agent"
                    activeKey={sortKey}
                    sortDir={sortDir}
                    onSort={handleSort}
                  />
                  <TableHead className="h-10 w-[112px] whitespace-nowrap text-right text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Actions
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedSystems.map((system) => {
                  const displayName = resolveHostDisplayName(system);
                  const role = resolveHostRole(system);
                  const roleLabel = resolveHostRoleLabel(role);
                  const subtitleParts = [roleLabel, system.domain?.trim()].filter(
                    Boolean
                  );
                  const previousHostnames = getPreviousHostnames(
                    system.hostname_history,
                    displayName
                  );
                  const hasHistory = previousHostnames.length > 0;
                  const ips = resolveHostValidIps(system);
                  const isEdr = isEdrManagedSystem(system);
                  const searchHref = caseId
                    ? orgSearchHref(caseId, { host: resolveHostSearchName(system) })
                    : null;
                  const workbenchHref = caseId
                    ? `/organization/${caseId}/system/${system.id}`
                    : null;
                  const isInspected = selectedSystemId === system.id;
                  const isMultiSelected = selectedSystems.includes(system.id);

                  return (
                    <TableRow
                      key={system.id}
                      aria-selected={isMultiSelected}
                      onClick={(e) => handleRowClick(system.id, e)}
                      className={cn(
                        "group cursor-pointer select-none border-border bg-transparent transition-colors hover:bg-accent/40",
                        isMultiSelected
                          ? "border-l-2 border-l-primary bg-primary/15 hover:bg-primary/20"
                          : isInspected
                            ? "border-l-2 border-l-primary/70 bg-primary/5 hover:bg-primary/10"
                            : null
                      )}
                    >
                      <TableCell className="min-w-[12rem] max-w-[18rem]">
                        <div className="flex items-start gap-2.5">
                          <div className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center">
                            {isMultiSelected ? (
                              <span
                                className="inline-flex h-4 w-4 items-center justify-center rounded-sm bg-primary text-primary-foreground"
                                aria-hidden
                              >
                                <Check className="h-3 w-3" />
                              </span>
                            ) : (
                              renderRoleIcon(role)
                            )}
                          </div>
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="truncate text-sm font-medium text-foreground">
                                {displayName}
                              </span>
                              {hasHistory ? (
                                <Tooltip>
                                  <TooltipTrigger asChild>
                                    <span
                                      className="inline-flex text-muted-foreground"
                                      onClick={(e) => e.stopPropagation()}
                                      aria-label="Hostname history"
                                    >
                                      <History className="h-3.5 w-3.5" />
                                    </span>
                                  </TooltipTrigger>
                                  <TooltipContent>
                                    <p className="font-medium">Previous hostnames</p>
                                    <p className="text-xs text-muted-foreground">
                                      {previousHostnames
                                        .map((h) => h.hostname)
                                        .join(", ")}
                                    </p>
                                  </TooltipContent>
                                </Tooltip>
                              ) : null}
                            </div>
                            {subtitleParts.length > 0 ? (
                              <p className="mt-0.5 truncate text-[11px] text-muted-foreground">
                                {subtitleParts.join(" · ")}
                              </p>
                            ) : null}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>{renderSignalsCell(system)}</TableCell>
                      <TableCell>{renderOsCell(system)}</TableCell>
                      <TableCell>
                        <IpListPopover ips={ips} />
                      </TableCell>
                      <TableCell>{renderAgentCell(system)}</TableCell>
                      <TableCell
                        className="text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="flex items-center justify-end gap-0.5">
                          {workbenchHref ? (
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="h-7 w-7 opacity-0 transition-opacity group-hover:opacity-100 focus-visible:opacity-100"
                                  asChild
                                >
                                  <Link
                                    href={workbenchHref}
                                    aria-label={`Open ${displayName} workbench`}
                                  >
                                    <ArrowUpRight className="h-3.5 w-3.5" />
                                  </Link>
                                </Button>
                              </TooltipTrigger>
                              <TooltipContent>Open host workbench</TooltipContent>
                            </Tooltip>
                          ) : null}
                          {searchHref ? (
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="h-7 w-7 opacity-0 transition-opacity group-hover:opacity-100 focus-visible:opacity-100"
                                  asChild
                                >
                                  <Link
                                    href={searchHref}
                                    aria-label={`Search ${displayName} timeline`}
                                  >
                                    <Search className="h-3.5 w-3.5" />
                                  </Link>
                                </Button>
                              </TooltipTrigger>
                              <TooltipContent>Search host timeline</TooltipContent>
                            </Tooltip>
                          ) : null}
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7 text-muted-foreground hover:text-foreground"
                                aria-label={`Actions for ${displayName}`}
                                disabled={deletingSystemId === system.id}
                              >
                                {deletingSystemId === system.id ? (
                                  <Loader2 className="h-4 w-4 animate-spin" />
                                ) : (
                                  <MoreHorizontal className="h-4 w-4" />
                                )}
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="w-56">
                              {workbenchHref ? (
                                <DropdownMenuItem asChild className="whitespace-nowrap">
                                  <Link href={workbenchHref}>
                                    <ArrowUpRight className="mr-2 h-4 w-4 shrink-0" />
                                    Open host workbench
                                  </Link>
                                </DropdownMenuItem>
                              ) : null}
                              <DropdownMenuItem
                                className="whitespace-nowrap"
                                onClick={() => setSelectedSystemId(system.id)}
                              >
                                <Server className="mr-2 h-4 w-4 shrink-0" />
                                Quick inspect
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                className="whitespace-nowrap"
                                onClick={() => handleToggleHostSelection(system.id)}
                              >
                                <Check className="mr-2 h-4 w-4 shrink-0" />
                                {isMultiSelected ? "Deselect host" : "Select host"}
                              </DropdownMenuItem>
                              {searchHref ? (
                                <DropdownMenuItem asChild className="whitespace-nowrap">
                                  <Link href={searchHref}>
                                    <Search className="mr-2 h-4 w-4 shrink-0" />
                                    Search host timeline
                                  </Link>
                                </DropdownMenuItem>
                              ) : null}
                              {onAcquireHost ? (
                                <>
                                  <DropdownMenuSeparator />
                                  {isEdr ? (
                                    <DropdownMenuItem
                                      className="whitespace-nowrap"
                                      onClick={() => onAcquireHost(system, "edr")}
                                    >
                                      <Download className="mr-2 h-4 w-4 shrink-0" />
                                      Acquire from EDR
                                    </DropdownMenuItem>
                                  ) : null}
                                  <DropdownMenuItem
                                    className="whitespace-nowrap"
                                    onClick={() => onAcquireHost(system, "offline")}
                                  >
                                    <HardDrive className="mr-2 h-4 w-4 shrink-0" />
                                    Add offline evidence
                                  </DropdownMenuItem>
                                </>
                              ) : null}
                              <DropdownMenuSeparator />
                              <DropdownMenuItem
                                className="whitespace-nowrap text-destructive focus:bg-destructive/10 focus:text-destructive"
                                onClick={() => onDeleteSystem(system.id)}
                              >
                                <Trash2 className="mr-2 h-4 w-4 shrink-0" />
                                Delete host
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}

        {/* Pagination Footer */}
        {systems.length > 0 && sortedSystems.length > 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-2.5 text-xs text-muted-foreground">
            <div className="flex items-center gap-3">
              <span className="tabular-nums">
                Showing {startRow}–{endRow} of {sortedSystems.length}{" "}
                {sortedSystems.length === 1 ? "host" : "hosts"}
              </span>
              <span className="hidden text-[11px] text-muted-foreground/80 md:inline">
                ⌘/Ctrl+click or Shift+click to select multiple
              </span>
            </div>
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-1.5">
                <span>Rows</span>
                <Select
                  value={String(pageSize)}
                  onValueChange={(v) => setPageSize(Number(v))}
                >
                  <SelectTrigger className="h-7 w-[68px] text-xs" aria-label="Rows per page">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="25">25</SelectItem>
                    <SelectItem value="50">50</SelectItem>
                    <SelectItem value="100">100</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="flex items-center gap-1">
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  className="h-7 w-7"
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  aria-label="Previous page"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </Button>
                <span className="px-1.5 tabular-nums text-foreground">
                  {safePage} / {totalPages}
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  className="h-7 w-7"
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  aria-label="Next page"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          </div>
        ) : null}

        {/* Quick-Inspect Host Drawer */}
        <Sheet
          open={selectedSystemId !== null}
          onOpenChange={(open) => !open && setSelectedSystemId(null)}
          modal={false}
        >
          <SheetContent
            side="right"
            showOverlay={false}
            showCloseButton={false}
            data-host-sheet=""
            className={cn(
              "w-full bg-card border-border text-foreground flex flex-col p-0 sm:max-w-none",
              acquisitionDetailOpen ? "sm:min-w-[42rem]" : null
            )}
          >
            {selectedSystemId != null &&
              (() => {
                const system = systems.find((s) => s.id === selectedSystemId);
                return system ? (
                  <SystemInfoSidebar
                    contentOnly
                    systemId={system.id}
                    systemName={resolveHostDisplayName(system)}
                    caseId={caseId}
                    initialSystem={system}
                    onUploadStateChange={onUploadStateChange}
                    onAcquisitionDetailChange={setAcquisitionDetailOpen}
                  />
                ) : null;
              })()}
          </SheetContent>
        </Sheet>
      </div>
    </TooltipProvider>
  );
};

export default SystemManagementTable;
