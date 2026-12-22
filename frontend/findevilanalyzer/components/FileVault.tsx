"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import {
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Copy,
  Download,
  FileCode2,
  Files,
  HardDrive,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import { formatBytes, cn } from "@/lib/utils";
import { apiFetch } from "@/lib/api-client";
import {
  ResizableDetailSheet,
  SHEET_SELECTABLE_ROW_ATTR,
} from "@/components/ResizableDetailSheet";
import { FileVaultFileDetailPanel } from "@/components/FileVaultFileDetailPanel";

export interface FileVaultFileRow {
  id: number;
  filename: string;
  original_path: string | null;
  size: number;
  source: string;
  host_name: string;
  /** ES `system_name` (usually folder_path) — use for Search hostname filters. */
  system_name?: string;
  system_id: number;
  hash_md5: string | null;
  hash_sha256: string | null;
  collected_at: string | null;
  status: string;
}

export interface FileVaultSettings {
  filevault_enabled: boolean;
  filevault_last_scan_at: string | null;
  scan_status: string;
  scan_progress: {
    mfts_discovered?: number;
    mfts_processed?: number;
    files_extracted?: number;
    files_uploaded?: number;
    errors?: string[];
  } | null;
  storage_used_bytes: number;
  storage_limit_bytes: number;
}

export interface FileVaultHostSummary {
  id: number;
  name: string;
  count: number;
}

export interface FileVaultSummary {
  total_count: number;
  edr_count?: number;
  by_source: Record<string, number>;
  hosts: FileVaultHostSummary[];
}

interface FileVaultPagination {
  count: number;
  next: string | null;
  previous: string | null;
}

interface FileVaultTableProps {
  orgId: string;
  systemIdFilter?: number | null;
  /** Open this file's detail sheet on load (deep-link from Search/timeline). */
  initialFileId?: number | null;
  showSettings?: boolean;
  /** Render inside a host workbench tab using host-scoped KPIs instead of org-wide totals. */
  embeddedHostMode?: boolean;
}

type FileVaultSourceFilter = "all" | "edr_acquired" | "4104" | "mft" | "registry";
type SortKey = "filename" | "host" | "size" | "collected_at";
type SortDir = "asc" | "desc";

const EDR_SOURCES = new Set(["edr", "sentinelone", "falcon", "crowdstrike", "velociraptor"]);

function formatCompactDate(value: string | null): string {
  if (!value) return "—";
  try {
    const d = new Date(value);
    if (Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1970) return "—";
    return d.toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" });
  } catch {
    return value;
  }
}

function compactHostLabel(name: string | null | undefined): string {
  const s = (name ?? "").trim();
  if (!s) return "—";
  return s.replace(/^\d{14}-/, "") || s;
}

function truncateHash(hash: string | null | undefined): string {
  const s = (hash ?? "").trim();
  if (!s) return "—";
  if (s.length <= 14) return s;
  return `${s.slice(0, 8)}…${s.slice(-4)}`;
}

function sourceLabel(source: string): string {
  const key = source.toLowerCase();
  if (key === "edr_acquired") return "EDR Acquired";
  if (key === "edr") return "EDR Acquired";
  if (key === "sentinelone") return "SentinelOne";
  if (key === "falcon" || key === "crowdstrike") return "CrowdStrike";
  if (key === "velociraptor") return "Velociraptor";
  if (key === "mft") return "MFT Resident";
  if (key === "4104") return "PowerShell 4104";
  if (key === "registry") return "Registry";
  return source || "Unknown";
}

function sourceBadgeClass(source: string): string {
  const key = source.toLowerCase();
  if (EDR_SOURCES.has(key) || key === "edr_acquired") {
    return "border-violet-500/35 bg-violet-500/10 text-violet-300";
  }
  if (key === "4104") {
    return "border-teal-500/35 bg-teal-500/10 text-teal-300";
  }
  if (key === "mft") {
    return "border-blue-500/35 bg-blue-500/10 text-blue-300";
  }
  if (key === "registry") {
    return "border-amber-500/35 bg-amber-500/10 text-amber-300";
  }
  return "border-border bg-muted/40 text-foreground/80";
}

function scanStatusBadgeClass(scanStatus: string): string {
  const s = scanStatus.toLowerCase();
  if (s === "complete" || s === "completed") {
    return "border-emerald-500/35 bg-emerald-500/10 text-emerald-300";
  }
  if (s === "scanning") {
    return "border-sky-500/35 bg-sky-500/10 text-sky-300";
  }
  if (s === "partial") {
    return "border-amber-500/35 bg-amber-500/10 text-amber-300";
  }
  if (s === "failed" || s === "error") {
    return "border-destructive/40 bg-destructive/10 text-destructive";
  }
  return "border-border bg-muted/40 text-muted-foreground";
}

export function FileVaultTable({
  orgId,
  systemIdFilter = null,
  initialFileId = null,
  showSettings = true,
  embeddedHostMode = false,
}: FileVaultTableProps) {
  const [files, setFiles] = useState<FileVaultFileRow[]>([]);
  const [settings, setSettings] = useState<FileVaultSettings | null>(null);
  const [summary, setSummary] = useState<FileVaultSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [toggling, setToggling] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [selectedFileId, setSelectedFileId] = useState<number | null>(
    initialFileId
  );
  const [copiedHashId, setCopiedHashId] = useState<number | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [totalCount, setTotalCount] = useState(0);
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [sourceFilter, setSourceFilter] = useState<FileVaultSourceFilter>("all");
  const [hostFilter, setHostFilter] = useState<string>("all");
  const [sortKey, setSortKey] = useState<SortKey>("collected_at");
  const [sortDir, setSortDir] = useState<SortDir>("desc");

  const filesRef = useRef<FileVaultFileRow[]>([]);
  const selectedIdRef = useRef<number | null>(null);
  filesRef.current = files;
  selectedIdRef.current = selectedFileId;

  const effectiveSystemId =
    systemIdFilter != null
      ? systemIdFilter
      : hostFilter !== "all"
        ? Number(hostFilter)
        : null;

  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
  const pageStart = totalCount === 0 ? 0 : (page - 1) * pageSize + 1;
  const pageEnd = Math.min(page * pageSize, totalCount);

  const fetchSettings = useCallback(async () => {
    const response = await apiFetch(`/api/organizations/${orgId}/filevault/`);
    if (!response.ok) {
      throw new Error("Failed to load FileVault settings");
    }
    return (await response.json()) as FileVaultSettings;
  }, [orgId]);

  const fetchFiles = useCallback(async () => {
    const params = new URLSearchParams();
    params.set("page", String(page));
    params.set("page_size", String(pageSize));
    params.set("sort", sortDir === "desc" ? `-${sortKey}` : sortKey);
    if (effectiveSystemId != null && Number.isFinite(effectiveSystemId)) {
      params.set("system_id", String(effectiveSystemId));
    }
    if (sourceFilter !== "all") {
      params.set("source", sourceFilter);
    }
    if (searchQuery.trim()) {
      params.set("q", searchQuery.trim());
    }
    const response = await apiFetch(
      `/api/organizations/${orgId}/filevault/files/?${params.toString()}`
    );
    if (!response.ok) {
      throw new Error("Failed to fetch FileVault files");
    }
    const data = await response.json();
    setFiles(data.files ?? []);
    const pagination = (data.pagination ?? {}) as FileVaultPagination;
    setTotalCount(typeof pagination.count === "number" ? pagination.count : 0);
    if (embeddedHostMode && data.host_summary) {
      setSummary(data.host_summary as FileVaultSummary);
    } else if (data.summary) {
      setSummary(data.summary as FileVaultSummary);
    }
  }, [effectiveSystemId, embeddedHostMode, orgId, page, pageSize, searchQuery, sortDir, sortKey, sourceFilter]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const settingsData = showSettings ? await fetchSettings() : null;
      await fetchFiles();
      if (settingsData) {
        setSettings(settingsData);
      }
      setHasLoadedOnce(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load FileVault");
    } finally {
      setLoading(false);
    }
  }, [fetchFiles, fetchSettings, showSettings]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    setPage(1);
  }, [systemIdFilter, sourceFilter, hostFilter, pageSize]);

  useEffect(() => {
    if (!showSettings || settings?.scan_status !== "scanning") return;
    const interval = setInterval(async () => {
      try {
        const next = await fetchSettings();
        setSettings(next);
        if (next.scan_status !== "scanning") {
          await fetchFiles();
        }
      } catch {
        /* ignore poll errors */
      }
    }, 5000);
    return () => clearInterval(interval);
  }, [fetchFiles, fetchSettings, settings?.scan_status, showSettings]);

  // ArrowUp / ArrowDown step through rows when the drawer is open.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      if (selectedIdRef.current == null) return;
      const list = filesRef.current;
      if (list.length === 0) return;
      const target = e.target as Node;
      if (
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        (target instanceof HTMLElement && target.isContentEditable)
      ) {
        return;
      }
      e.preventDefault();
      const idx = list.findIndex((f) => f.id === selectedIdRef.current);
      const nextIdx =
        e.key === "ArrowDown"
          ? idx < 0
            ? 0
            : Math.min(idx + 1, list.length - 1)
          : idx <= 0
            ? 0
            : idx - 1;
      setSelectedFileId(list[nextIdx].id);
    };
    document.addEventListener("keydown", onKeyDown, true);
    return () => document.removeEventListener("keydown", onKeyDown, true);
  }, []);

  const applySearch = () => {
    setPage(1);
    setSearchQuery(searchInput.trim());
  };

  const clearFilters = () => {
    setSearchInput("");
    setSearchQuery("");
    setSourceFilter("all");
    setHostFilter("all");
    setPage(1);
  };

  const hasActiveFilters =
    Boolean(searchQuery || searchInput.trim()) ||
    sourceFilter !== "all" ||
    (systemIdFilter == null && hostFilter !== "all");

  const handleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir(key === "collected_at" || key === "size" ? "desc" : "asc");
    }
    setPage(1);
  };

  const handleToggle = async (enabled: boolean) => {
    setToggling(true);
    try {
      const response = await apiFetch(`/api/organizations/${orgId}/filevault/`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filevault_enabled: enabled }),
      });
      if (!response.ok) throw new Error("Failed to update FileVault settings");
      const data = (await response.json()) as FileVaultSettings;
      setSettings(data);
      if (enabled) {
        await fetchFiles();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update settings");
    } finally {
      setToggling(false);
    }
  };

  const handleScan = async () => {
    setScanning(true);
    try {
      const response = await apiFetch(
        `/api/organizations/${orgId}/filevault/scan/`,
        { method: "POST" }
      );
      if (!response.ok) {
        const body = await response.json().catch(() => ({}));
        throw new Error(body.error || "Failed to start scan");
      }
      const data = await fetchSettings();
      setSettings(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start scan");
    } finally {
      setScanning(false);
    }
  };

  const handleDownload = async (fileId: number, filename: string) => {
    try {
      const response = await apiFetch(
        `/api/organizations/${orgId}/filevault/files/${fileId}/download/`
      );
      if (!response.ok) throw new Error("Download failed");
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed");
    }
  };

  const handleCopyHash = async (fileId: number, hash: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedHashId(fileId);
      window.setTimeout(() => {
        setCopiedHashId((cur) => (cur === fileId ? null : cur));
      }, 1500);
    } catch {
      // Clipboard may be unavailable outside HTTPS.
    }
  };

  const summaryCounts = useMemo(() => {
    const bySource = summary?.by_source ?? {};
    const mft = bySource.mft ?? 0;
    const ps4104 = bySource["4104"] ?? 0;
    const registry = bySource.registry ?? 0;
    const edrCount =
      typeof summary?.edr_count === "number"
        ? summary.edr_count
        : Object.entries(bySource).reduce(
            (sum, [src, cnt]) => (EDR_SOURCES.has(src.toLowerCase()) ? sum + cnt : sum),
            0
          );
    const total = summary?.total_count ?? totalCount;
    const hosts = summary?.hosts ?? [];
    return { mft, ps4104, edrCount, registry, total, hosts };
  }, [summary, totalCount]);

  const storagePercent = useMemo(() => {
    if (!settings || !settings.storage_limit_bytes) return 0;
    return Math.min(
      100,
      Math.max(0, (settings.storage_used_bytes / settings.storage_limit_bytes) * 100)
    );
  }, [settings]);

  const showTable = settings?.filevault_enabled || !showSettings;

  const SortHeader = ({
    columnKey,
    label,
    align = "left",
  }: {
    columnKey: SortKey;
    label: string;
    align?: "left" | "right";
  }) => {
    const active = sortKey === columnKey;
    return (
      <TableHead
        onClick={() => handleSort(columnKey)}
        className={cn(
          "h-9 px-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground cursor-pointer select-none whitespace-nowrap hover:text-foreground",
          align === "right" ? "text-right" : "text-left"
        )}
      >
        <span
          className={cn(
            "inline-flex items-center gap-1",
            align === "right" && "justify-end"
          )}
        >
          {label}
          {active ? (
            sortDir === "asc" ? (
              <ChevronUp className="h-3.5 w-3.5 shrink-0 text-foreground" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-foreground" />
            )
          ) : (
            <ArrowUpDown className="h-3 w-3 shrink-0 opacity-40" aria-hidden />
          )}
        </span>
      </TableHead>
    );
  };

  return (
    <TooltipProvider>
      <div className="space-y-4">
        {/* Unified page header + controls */}
        {showSettings && (
          <div className="flex flex-wrap lg:flex-nowrap items-start justify-between gap-3">
            <div className="min-w-0">
              <h1 className="text-2xl font-semibold tracking-tight text-foreground">
                FileVault
              </h1>
              <p className="text-sm text-muted-foreground mt-0.5">
                Individual EDR acquisitions, PowerShell 4104 scripts, and MFT resident streams.
                {systemIdFilter != null && " Filtered to the selected host."}
              </p>
            </div>
            {settings && (
              <div className="flex flex-wrap items-center gap-2 pt-0.5 shrink-0">
                <div className="flex items-center gap-2 rounded-md border border-border bg-card px-2.5 h-8">
                  <Switch
                    id="filevault-enabled"
                    checked={settings.filevault_enabled}
                    disabled={toggling}
                    onCheckedChange={handleToggle}
                    className="scale-90"
                  />
                  <Label
                    htmlFor="filevault-enabled"
                    className="text-xs font-medium cursor-pointer whitespace-nowrap"
                  >
                    {settings.filevault_enabled ? "Enabled" : "Disabled"}
                  </Label>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  className="h-8 text-xs gap-1.5"
                  disabled={!settings.filevault_enabled || scanning}
                  onClick={handleScan}
                >
                  {scanning ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3.5 w-3.5" />
                  )}
                  Scan MFT
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-8 text-xs"
                  onClick={() => void loadAll()}
                  disabled={loading}
                >
                  Refresh
                </Button>
              </div>
            )}
          </div>
        )}

        {/* Compact malware safety banner */}
        <div className="flex items-center gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
          <p className="leading-snug">
            <span className="font-medium text-amber-300">Read-only triage:</span> Files may be
            malicious. Inspect with Text/Hex preview first; download for offline analysis only.
          </p>
        </div>

        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {/* Compact 4-card host-scoped KPI strip when embedded in Host Workbench */}
        {embeddedHostMode && hasLoadedOnce && (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <button
              type="button"
              onClick={() => setSourceFilter("all")}
              className={cn(
                "rounded-lg border bg-card p-3 text-left transition-colors hover:bg-muted/40 min-w-0",
                sourceFilter === "all" ? "border-primary/60" : "border-border"
              )}
            >
              <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                <span className="truncate">Host Files</span>
                <Files className="h-3.5 w-3.5 shrink-0" />
              </div>
              <div className="mt-1.5 text-xl font-semibold tabular-nums text-foreground">
                {summaryCounts.total.toLocaleString()}
              </div>
            </button>
            <button
              type="button"
              onClick={() =>
                setSourceFilter((prev) => (prev === "edr_acquired" ? "all" : "edr_acquired"))
              }
              className={cn(
                "rounded-lg border bg-card p-3 text-left transition-colors hover:bg-muted/40 min-w-0",
                sourceFilter === "edr_acquired" ? "border-violet-500/70 bg-violet-500/5" : "border-border"
              )}
            >
              <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                <span className="truncate">EDR Acquired</span>
                <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-violet-400" />
              </div>
              <div className="mt-1.5 text-xl font-semibold tabular-nums text-foreground">
                {summaryCounts.edrCount.toLocaleString()}
              </div>
            </button>
            <button
              type="button"
              onClick={() =>
                setSourceFilter((prev) => (prev === "4104" ? "all" : "4104"))
              }
              className={cn(
                "rounded-lg border bg-card p-3 text-left transition-colors hover:bg-muted/40 min-w-0",
                sourceFilter === "4104" ? "border-teal-500/70 bg-teal-500/5" : "border-border"
              )}
            >
              <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                <span className="truncate">PowerShell 4104</span>
                <Terminal className="h-3.5 w-3.5 shrink-0 text-teal-400" />
              </div>
              <div className="mt-1.5 text-xl font-semibold tabular-nums text-foreground">
                {summaryCounts.ps4104.toLocaleString()}
              </div>
            </button>
            <button
              type="button"
              onClick={() =>
                setSourceFilter((prev) => (prev === "mft" ? "all" : "mft"))
              }
              className={cn(
                "rounded-lg border bg-card p-3 text-left transition-colors hover:bg-muted/40 min-w-0",
                sourceFilter === "mft" ? "border-blue-500/70 bg-blue-500/5" : "border-border"
              )}
            >
              <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                <span className="truncate">MFT Resident</span>
                <FileCode2 className="h-3.5 w-3.5 shrink-0 text-blue-400" />
              </div>
              <div className="mt-1.5 text-xl font-semibold tabular-nums text-foreground">
                {summaryCounts.mft.toLocaleString()}
              </div>
            </button>
          </div>
        )}

        {/* 5-card clickable KPI strip */}
        {showSettings && !hasLoadedOnce && loading && (
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3">
            {Array.from({ length: 5 }).map((_, i) => (
              <div key={i} className="rounded-lg border border-border bg-card p-3.5 space-y-2">
                <Skeleton className="h-4 w-20" />
                <Skeleton className="h-7 w-14" />
                <Skeleton className="h-3 w-28" />
              </div>
            ))}
          </div>
        )}

        {showSettings && settings && hasLoadedOnce && (
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3">
            <button
              type="button"
              onClick={() => setSourceFilter("all")}
              className={cn(
                "rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring min-w-0",
                sourceFilter === "all" ? "border-primary/60" : "border-border"
              )}
            >
              <div className="flex items-center justify-between gap-1 text-xs font-medium text-muted-foreground">
                <span className="truncate">Total Files</span>
                <Files className="h-4 w-4 shrink-0 text-muted-foreground" />
              </div>
              <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
                {summaryCounts.total.toLocaleString()}
              </div>
              <div className="mt-0.5 truncate text-xs text-muted-foreground">
                Across {summaryCounts.hosts.length}{" "}
                {summaryCounts.hosts.length === 1 ? "host" : "hosts"}
              </div>
            </button>

            <button
              type="button"
              onClick={() =>
                setSourceFilter((prev) => (prev === "edr_acquired" ? "all" : "edr_acquired"))
              }
              className={cn(
                "rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring min-w-0",
                sourceFilter === "edr_acquired"
                  ? "border-violet-500/70 bg-violet-500/5"
                  : "border-border"
              )}
            >
              <div className="flex items-center justify-between gap-1 text-xs font-medium text-muted-foreground">
                <span className="truncate">EDR Acquired</span>
                <ShieldCheck className="h-4 w-4 shrink-0 text-violet-400" />
              </div>
              <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
                {summaryCounts.edrCount.toLocaleString()}
              </div>
              <div className="mt-0.5 truncate text-xs text-muted-foreground">
                {sourceFilter === "edr_acquired"
                  ? "Filter active · click to clear"
                  : "Single-file EDR fetches"}
              </div>
            </button>

            <button
              type="button"
              onClick={() =>
                setSourceFilter((prev) => (prev === "4104" ? "all" : "4104"))
              }
              className={cn(
                "rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring min-w-0",
                sourceFilter === "4104"
                  ? "border-teal-500/70 bg-teal-500/5"
                  : "border-border"
              )}
            >
              <div className="flex items-center justify-between gap-1 text-xs font-medium text-muted-foreground">
                <span className="truncate">PowerShell 4104</span>
                <Terminal className="h-4 w-4 shrink-0 text-teal-400" />
              </div>
              <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
                {summaryCounts.ps4104.toLocaleString()}
              </div>
              <div className="mt-0.5 truncate text-xs text-muted-foreground">
                {sourceFilter === "4104"
                  ? "Filter active · click to clear"
                  : "High-signal script blocks"}
              </div>
            </button>

            <button
              type="button"
              onClick={() =>
                setSourceFilter((prev) => (prev === "mft" ? "all" : "mft"))
              }
              className={cn(
                "rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring min-w-0",
                sourceFilter === "mft"
                  ? "border-blue-500/70 bg-blue-500/5"
                  : "border-border"
              )}
            >
              <div className="flex items-center justify-between gap-1 text-xs font-medium text-muted-foreground">
                <span className="truncate">MFT Resident</span>
                <FileCode2 className="h-4 w-4 shrink-0 text-blue-400" />
              </div>
              <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
                {summaryCounts.mft.toLocaleString()}
              </div>
              <div className="mt-0.5 truncate text-xs text-muted-foreground">
                {sourceFilter === "mft"
                  ? "Filter active · click to clear"
                  : "Extracted resident streams"}
              </div>
            </button>

            <div className="rounded-lg border border-border bg-card p-3.5 text-left min-w-0">
              <div className="flex items-center justify-between gap-1.5 text-xs font-medium text-muted-foreground">
                <span className="truncate">Vault Storage</span>
                <Badge
                  variant="outline"
                  className={cn(
                    "h-5 px-1.5 text-[10px] font-medium capitalize shrink-0",
                    scanStatusBadgeClass(settings.scan_status)
                  )}
                >
                  {settings.scan_status}
                </Badge>
              </div>
              <div className="mt-2 flex items-baseline gap-1 text-sm font-semibold tabular-nums text-foreground whitespace-nowrap">
                <span>{formatBytes(settings.storage_used_bytes)}</span>
                <span className="text-[11px] font-normal text-muted-foreground">
                  / {formatBytes(settings.storage_limit_bytes)}
                </span>
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-muted">
                <div
                  className="h-full rounded-full bg-primary transition-all"
                  style={{ width: `${storagePercent}%` }}
                />
              </div>
              <div className="mt-1.5 flex items-center gap-1 text-[11px] text-muted-foreground min-w-0">
                <HardDrive className="h-3 w-3 shrink-0" />
                {settings.scan_status === "scanning" && settings.scan_progress ? (
                  <span className="truncate tabular-nums">
                    MFTs {settings.scan_progress.mfts_processed ?? 0}/
                    {settings.scan_progress.mfts_discovered ?? 0}
                  </span>
                ) : settings.filevault_last_scan_at ? (
                  <span className="truncate tabular-nums">
                    Last {formatCompactDate(settings.filevault_last_scan_at)}
                  </span>
                ) : (
                  <span className="truncate">No scan yet</span>
                )}
              </div>
            </div>
          </div>
        )}

        {!showTable ? (
          <div className="rounded-lg border border-border bg-card py-12 px-6 text-center text-sm text-muted-foreground">
            FileVault is disabled. Toggle <span className="text-foreground font-medium">Enabled</span>{" "}
            above to store individual EDR acquisitions, MFT resident streams, and PowerShell 4104
            scripts across this organization.
          </div>
        ) : (
          <div className="space-y-3">
            {/* Single-row filter toolbar */}
            <div className="flex flex-wrap lg:flex-nowrap items-center justify-between gap-2">
              <div className="flex flex-wrap lg:flex-nowrap items-center gap-1.5 min-w-0">
                <ToggleGroup
                  type="single"
                  value={sourceFilter}
                  onValueChange={(value) => {
                    if (
                      value === "all" ||
                      value === "edr_acquired" ||
                      value === "4104" ||
                      value === "mft" ||
                      value === "registry"
                    ) {
                      setSourceFilter(value);
                    }
                  }}
                  className="rounded-md border border-border bg-card p-0.5 shrink-0"
                >
                  <ToggleGroupItem
                    value="all"
                    className="h-8 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground whitespace-nowrap"
                  >
                    All
                  </ToggleGroupItem>
                  <ToggleGroupItem
                    value="edr_acquired"
                    className="h-8 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground whitespace-nowrap"
                  >
                    EDR
                    <span className="ml-1 text-muted-foreground tabular-nums">
                      ({summaryCounts.edrCount.toLocaleString()})
                    </span>
                  </ToggleGroupItem>
                  <ToggleGroupItem
                    value="4104"
                    className="h-8 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground whitespace-nowrap"
                  >
                    4104
                    <span className="ml-1 text-muted-foreground tabular-nums">
                      ({summaryCounts.ps4104.toLocaleString()})
                    </span>
                  </ToggleGroupItem>
                  <ToggleGroupItem
                    value="mft"
                    className="h-8 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground whitespace-nowrap"
                  >
                    MFT
                    <span className="ml-1 text-muted-foreground tabular-nums">
                      ({summaryCounts.mft.toLocaleString()})
                    </span>
                  </ToggleGroupItem>
                  {summaryCounts.registry > 0 && (
                    <ToggleGroupItem
                      value="registry"
                      className="h-8 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground whitespace-nowrap"
                    >
                      Registry
                      <span className="ml-1 text-muted-foreground tabular-nums">
                        ({summaryCounts.registry.toLocaleString()})
                      </span>
                    </ToggleGroupItem>
                  )}
                </ToggleGroup>

                {systemIdFilter == null && summaryCounts.hosts.length > 0 && (
                  <Select value={hostFilter} onValueChange={setHostFilter}>
                    <SelectTrigger
                      className="h-8 w-[180px] text-xs bg-card shrink-0"
                      aria-label="Filter by host"
                    >
                      <SelectValue placeholder="All hosts" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All hosts</SelectItem>
                      {summaryCounts.hosts.map((host) => (
                        <SelectItem key={host.id} value={String(host.id)}>
                          {compactHostLabel(host.name)} ({host.count.toLocaleString()})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}

                {hasActiveFilters && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={clearFilters}
                    className="h-8 px-2 text-xs text-muted-foreground hover:text-foreground shrink-0 whitespace-nowrap"
                  >
                    <X className="h-3.5 w-3.5 mr-1" />
                    Clear
                  </Button>
                )}
              </div>

              <form
                className="flex items-center gap-1.5 w-full lg:w-auto shrink-0"
                onSubmit={(e) => {
                  e.preventDefault();
                  applySearch();
                }}
              >
                <div className="relative flex-1 lg:w-56 xl:w-64">
                  <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    value={searchInput}
                    onChange={(e) => setSearchInput(e.target.value)}
                    placeholder="Search file, path, hash…"
                    className="h-8 pl-8 pr-7 text-xs bg-card"
                    aria-label="Search FileVault files"
                  />
                  {searchInput && (
                    <button
                      type="button"
                      onClick={() => {
                        setSearchInput("");
                        setSearchQuery("");
                        setPage(1);
                      }}
                      aria-label="Clear search"
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
                <Button
                  type="submit"
                  variant="secondary"
                  size="sm"
                  className="h-8 px-2.5 text-xs shrink-0"
                  disabled={loading}
                >
                  Search
                </Button>
              </form>
            </div>

            {/* Single-surface sortable table */}
            <div className="rounded-lg border border-border bg-card overflow-hidden">
              {loading && files.length === 0 ? (
                <div className="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
                  <Loader2 className="h-4 w-4 animate-spin text-primary" />
                  Loading FileVault files…
                </div>
              ) : files.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-3 py-12 px-6 text-center">
                  <p className="text-sm text-muted-foreground">
                    {hasActiveFilters
                      ? `No files match${searchQuery ? ` “${searchQuery}”` : ""}${
                          sourceFilter !== "all"
                            ? ` in ${sourceLabel(sourceFilter)}`
                            : ""
                        }.`
                      : "No files found in FileVault yet."}
                  </p>
                  {hasActiveFilters && (
                    <Button variant="outline" size="sm" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  )}
                </div>
              ) : (
                <>
                  <div className="overflow-x-auto">
                    <Table className="w-full text-sm">
                      <TableHeader className="bg-muted/25">
                        <TableRow className="border-b border-border hover:bg-transparent">
                          <SortHeader columnKey="filename" label="File" />
                          <SortHeader columnKey="host" label="Host" />
                          <TableHead className="h-9 px-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            Source
                          </TableHead>
                          <TableHead className="h-9 px-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            MD5
                          </TableHead>
                          <SortHeader columnKey="size" label="Size" align="right" />
                          <SortHeader columnKey="collected_at" label="Collected" />
                          <TableHead className="h-9 px-2.5 text-right text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            <span className="sr-only">Download</span>
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {files.map((file) => {
                          const isSelected = selectedFileId === file.id;
                          const shortHost = compactHostLabel(file.host_name);
                          return (
                            <TableRow
                              key={file.id}
                              {...{ [SHEET_SELECTABLE_ROW_ATTR]: "" }}
                              aria-selected={isSelected}
                              className={cn(
                                "cursor-pointer border-b border-border/70 last:border-b-0 hover:bg-muted/40 transition-colors",
                                isSelected &&
                                  "bg-muted/60 shadow-[inset_2px_0_0_0_hsl(var(--primary))]"
                              )}
                              onClick={() => setSelectedFileId(file.id)}
                            >
                              <TableCell className="py-2 px-2.5 max-w-[300px]">
                                <div
                                  className="truncate font-medium text-foreground"
                                  title={file.filename}
                                >
                                  {file.filename}
                                </div>
                                {file.original_path && (
                                  <div
                                    className="truncate text-[11px] leading-tight text-muted-foreground font-mono"
                                    title={file.original_path}
                                  >
                                    {file.original_path}
                                  </div>
                                )}
                              </TableCell>
                              <TableCell
                                className="py-2 px-2.5 text-xs text-foreground whitespace-nowrap max-w-[160px] truncate"
                                title={file.host_name}
                              >
                                {shortHost}
                              </TableCell>
                              <TableCell className="py-2 px-2.5 whitespace-nowrap">
                                <Badge
                                  variant="outline"
                                  className={cn(
                                    "h-5 px-2 text-[11px] font-normal whitespace-nowrap",
                                    sourceBadgeClass(file.source)
                                  )}
                                >
                                  {sourceLabel(file.source)}
                                </Badge>
                              </TableCell>
                              <TableCell className="py-2 px-2.5 whitespace-nowrap">
                                {file.hash_md5 ? (
                                  <div className="inline-flex items-center gap-1">
                                    <Tooltip>
                                      <TooltipTrigger asChild>
                                        <span className="font-mono text-xs text-muted-foreground tabular-nums">
                                          {truncateHash(file.hash_md5)}
                                        </span>
                                      </TooltipTrigger>
                                      <TooltipContent side="top" className="font-mono text-xs">
                                        {file.hash_md5}
                                      </TooltipContent>
                                    </Tooltip>
                                    <button
                                      type="button"
                                      aria-label={`Copy MD5 for ${file.filename}`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        void handleCopyHash(file.id, file.hash_md5!);
                                      }}
                                      className="rounded p-0.5 text-muted-foreground/70 hover:text-foreground hover:bg-muted transition-colors"
                                    >
                                      {copiedHashId === file.id ? (
                                        <Check className="h-3 w-3 text-emerald-400" />
                                      ) : (
                                        <Copy className="h-3 w-3" />
                                      )}
                                    </button>
                                  </div>
                                ) : (
                                  <span className="text-xs text-muted-foreground">—</span>
                                )}
                              </TableCell>
                              <TableCell className="py-2 px-2.5 text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                                {formatBytes(file.size)}
                              </TableCell>
                              <TableCell className="py-2 px-2.5 text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                                {formatCompactDate(file.collected_at)}
                              </TableCell>
                              <TableCell className="py-2 px-2.5 text-right whitespace-nowrap">
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="h-7 w-7 text-muted-foreground hover:text-foreground"
                                  aria-label={`Download ${file.filename}`}
                                  disabled={file.status !== "available"}
                                  onClick={(event) => {
                                    event.stopPropagation();
                                    void handleDownload(file.id, file.filename);
                                  }}
                                >
                                  <Download className="h-3.5 w-3.5" />
                                </Button>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  </div>

                  {/* Pagination footer */}
                  <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2.5 text-xs text-muted-foreground">
                    <div className="flex items-center gap-3">
                      <span className="tabular-nums">
                        Showing {pageStart.toLocaleString()}–{pageEnd.toLocaleString()} of{" "}
                        {totalCount.toLocaleString()} file{totalCount !== 1 ? "s" : ""}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <span>Rows:</span>
                        <Select
                          value={String(pageSize)}
                          onValueChange={(v) => setPageSize(Number(v))}
                        >
                          <SelectTrigger className="h-7 w-[68px] text-xs bg-background">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="25">25</SelectItem>
                            <SelectItem value="50">50</SelectItem>
                            <SelectItem value="100">100</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="tabular-nums">
                        Page {page} of {totalPages}
                      </span>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={page <= 1 || loading}
                        onClick={() => setPage((p) => Math.max(1, p - 1))}
                        className="h-7 px-2 gap-1 text-xs"
                      >
                        <ChevronLeft className="h-3.5 w-3.5" />
                        Prev
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={page >= totalPages || loading}
                        onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                        className="h-7 px-2 gap-1 text-xs"
                      >
                        Next
                        <ChevronRight className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        )}

        {/* Default resizable caret detail sidebar (1-click row switching enabled) */}
        <ResizableDetailSheet
          open={selectedFileId !== null}
          onOpenChange={(open) => !open && setSelectedFileId(null)}
          storageKey="fe.filevault-sidebar.width"
          defaultWidth={720}
          resizeLabel="Resize file panel"
          closeLabel="Close file panel"
        >
          {selectedFileId != null && (() => {
            const selected = files.find((file) => file.id === selectedFileId);
            const stub: FileVaultFileRow = selected ?? {
              id: selectedFileId,
              filename: "Loading…",
              original_path: null,
              size: 0,
              source: "mft",
              host_name: "",
              system_name: "",
              system_id: systemIdFilter ?? 0,
              hash_md5: null,
              hash_sha256: null,
              collected_at: null,
              status: "available",
            };
            return (
              <FileVaultFileDetailPanel
                key={selectedFileId}
                orgId={orgId}
                file={stub}
                onDownload={handleDownload}
              />
            );
          })()}
        </ResizableDetailSheet>
      </div>
    </TooltipProvider>
  );
}

interface FileVaultProps {
  orgId: string;
  systemId?: number;
}

const FileVault: React.FC<FileVaultProps> = ({ orgId, systemId }) => (
  <FileVaultTable orgId={orgId} systemIdFilter={systemId ?? null} showSettings={false} />
);

export default FileVault;
