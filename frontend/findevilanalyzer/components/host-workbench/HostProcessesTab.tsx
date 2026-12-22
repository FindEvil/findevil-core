"use client";

import * as React from "react";
import Link from "next/link";
import {
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Copy,
  GitFork,
  List,
  Loader2,
  RefreshCw,
  Search,
  Terminal,
  X,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { apiFetch } from "@/lib/api-client";
import { cn } from "@/lib/utils";
import {
  ResizableDetailSheet,
  SHEET_SELECTABLE_ROW_ATTR,
} from "@/components/ResizableDetailSheet";
import {
  buildHostSearchHref,
  formatUtcDateTime,
  sourceBadgeLabel,
  type HostProcessListResponse,
  type HostProcessRow,
} from "./types";

interface HostProcessesTabProps {
  orgId: string;
  systemId: number;
  esSystemName: string;
  onSynced?: () => void;
}

interface TreeNode {
  key: string;
  pid: number;
  ppid: number | null;
  name: string;
  parentName: string;
  source: string;
  createdTime: string | null;
  commandLine: string;
  user: string;
  processRow: HostProcessRow;
  children: TreeNode[];
}

function buildProcessForest(rows: HostProcessRow[]): TreeNode[] {
  const nodesByPid = new Map<number, TreeNode>();
  const allNodes: TreeNode[] = [];
  for (const row of rows) {
    for (const inst of row.pid_instances || []) {
      const node: TreeNode = {
        key: `${row.id}-${inst.pid}-${inst.source}-${inst.created_time ?? ""}`,
        pid: inst.pid,
        ppid: inst.ppid,
        name: row.name,
        parentName: inst.parent_name,
        source: inst.source,
        createdTime: inst.created_time,
        commandLine: inst.command_line,
        user: inst.user,
        processRow: row,
        children: [],
      };
      allNodes.push(node);
      if (!nodesByPid.has(inst.pid)) {
        nodesByPid.set(inst.pid, node);
      }
    }
  }
  const roots: TreeNode[] = [];
  for (const node of allNodes) {
    const parent =
      node.ppid != null && node.ppid !== node.pid ? nodesByPid.get(node.ppid) : undefined;
    if (parent) {
      parent.children.push(node);
    } else {
      roots.push(node);
    }
  }
  roots.sort((a, b) => a.pid - b.pid);
  return roots;
}

export function HostProcessesTab({
  orgId,
  systemId,
  esSystemName,
  onSynced,
}: HostProcessesTabProps) {
  const [data, setData] = React.useState<HostProcessListResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [syncing, setSyncing] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const [viewMode, setViewMode] = React.useState<"inventory" | "tree">("inventory");
  const [searchInput, setSearchInput] = React.useState("");
  const [searchQuery, setSearchQuery] = React.useState("");
  const [sourceFilter, setSourceFilter] = React.useState("all");
  const [lolbinOnly, setLolbinOnly] = React.useState(false);
  const [hasCmdlineOnly, setHasCmdlineOnly] = React.useState(false);
  const [taggedOnly, setTaggedOnly] = React.useState(false);
  const [sort, setSort] = React.useState("-last_seen");
  const [page, setPage] = React.useState(1);

  const [selected, setSelected] = React.useState<HostProcessRow | null>(null);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);

  const fetchProcesses = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      params.set("page", String(viewMode === "tree" ? 1 : page));
      params.set("page_size", String(viewMode === "tree" ? 200 : 50));
      params.set("sort", sort);
      if (searchQuery.trim()) params.set("q", searchQuery.trim());
      if (sourceFilter !== "all") params.set("source", sourceFilter);
      if (lolbinOnly) params.set("lolbin", "1");
      if (hasCmdlineOnly) params.set("has_cmdline", "1");
      if (taggedOnly) params.set("tagged", "1");
      if (viewMode === "tree") params.set("has_pid_tree", "1");

      const res = await apiFetch(`/api/systems/${systemId}/processes/?${params.toString()}`);
      if (!res.ok) throw new Error(`Failed to load processes (${res.status})`);
      const json = (await res.json()) as HostProcessListResponse;
      setData(json);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load processes");
    } finally {
      setLoading(false);
    }
  }, [hasCmdlineOnly, lolbinOnly, page, searchQuery, sort, sourceFilter, systemId, taggedOnly, viewMode]);

  React.useEffect(() => {
    void fetchProcesses();
  }, [fetchProcesses]);

  React.useEffect(() => {
    setPage(1);
  }, [searchQuery, sourceFilter, lolbinOnly, hasCmdlineOnly, taggedOnly, viewMode]);

  const handleSync = async () => {
    setSyncing(true);
    setError(null);
    try {
      const res = await apiFetch(`/api/systems/${systemId}/processes/sync/`, {
        method: "POST",
      });
      if (!res.ok) throw new Error(`Sync failed (${res.status})`);
      await fetchProcesses();
      onSynced?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sync failed");
    } finally {
      setSyncing(false);
    }
  };

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((c) => (c === key ? null : c)), 1400);
    } catch {
      // Ignore clipboard failures
    }
  };

  const summary = data?.summary;
  const availableSources = React.useMemo(() => {
    return Object.entries(summary?.by_source ?? {}).sort((a, b) => b[1] - a[1]);
  }, [summary]);
  const treeRoots = React.useMemo(
    () => (viewMode === "tree" ? buildProcessForest(data?.processes ?? []) : []),
    [data?.processes, viewMode]
  );

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setSearchQuery(searchInput);
          }}
          className="flex flex-1 min-w-[240px] max-w-md items-center gap-2"
        >
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search name, path, cmdline, hash... (Enter)"
              className="h-8 pl-8 pr-8 text-xs bg-card"
            />
            {searchInput ? (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => {
                  setSearchInput("");
                  setSearchQuery("");
                }}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            ) : null}
          </div>
          <Button type="submit" variant="outline" size="sm" className="h-8 text-xs">
            Filter
          </Button>
        </form>

        <div className="flex flex-wrap items-center gap-2">
          <ToggleGroup
            type="single"
            value={viewMode}
            onValueChange={(v) => {
              if (v === "inventory" || v === "tree") setViewMode(v);
            }}
            className="rounded-md border border-border bg-card p-0.5"
          >
            <ToggleGroupItem value="inventory" className="h-7 px-2.5 text-xs gap-1.5">
              <List className="h-3.5 w-3.5" />
              Inventory
            </ToggleGroupItem>
            <ToggleGroupItem value="tree" className="h-7 px-2.5 text-xs gap-1.5">
              <GitFork className="h-3.5 w-3.5" />
              Process Tree
            </ToggleGroupItem>
          </ToggleGroup>

          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 gap-1.5 text-xs"
            disabled={syncing}
            onClick={() => void handleSync()}
          >
            {syncing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            Sync from ES
          </Button>
        </div>
      </div>

      {/* Filter pills */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => setSourceFilter("all")}
          className={cn(
            "rounded-full border px-2.5 py-1 text-xs transition-colors",
            sourceFilter === "all"
              ? "border-primary bg-primary/15 text-foreground"
              : "border-border bg-card text-muted-foreground hover:text-foreground"
          )}
        >
          All ({(summary?.total ?? 0).toLocaleString()})
        </button>
        {availableSources.map(([src, cnt]) => (
          <button
            key={src}
            type="button"
            onClick={() => setSourceFilter((cur) => (cur === src ? "all" : src))}
            className={cn(
              "rounded-full border px-2.5 py-1 text-xs transition-colors tabular-nums",
              sourceFilter === src
                ? "border-violet-500/70 bg-violet-500/15 text-foreground"
                : "border-border bg-card text-muted-foreground hover:text-foreground"
            )}
          >
            {sourceBadgeLabel(src)} ({cnt.toLocaleString()})
          </button>
        ))}

        <div className="mx-1 h-4 w-px bg-border" />

        <button
          type="button"
          onClick={() => setLolbinOnly((v) => !v)}
          className={cn(
            "rounded-full border px-2.5 py-1 text-xs transition-colors tabular-nums",
            lolbinOnly
              ? "border-amber-500/70 bg-amber-500/15 text-amber-200"
              : "border-border bg-card text-muted-foreground hover:text-foreground"
          )}
        >
          LOLBins ({summary?.lolbin_count ?? 0})
        </button>
        <button
          type="button"
          onClick={() => setHasCmdlineOnly((v) => !v)}
          className={cn(
            "rounded-full border px-2.5 py-1 text-xs transition-colors tabular-nums",
            hasCmdlineOnly
              ? "border-teal-500/70 bg-teal-500/15 text-teal-200"
              : "border-border bg-card text-muted-foreground hover:text-foreground"
          )}
        >
          With Cmdline ({summary?.with_cmdline_count ?? 0})
        </button>
        <button
          type="button"
          onClick={() => setTaggedOnly((v) => !v)}
          className={cn(
            "rounded-full border px-2.5 py-1 text-xs transition-colors tabular-nums",
            taggedOnly
              ? "border-rose-500/70 bg-rose-500/15 text-rose-200"
              : "border-border bg-card text-muted-foreground hover:text-foreground"
          )}
        >
          Flagged ({summary?.tagged_count ?? 0})
        </button>
      </div>

      {error ? (
        <div className="rounded-md border border-destructive/50 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {error}
        </div>
      ) : null}

      {loading ? (
        <div className="flex items-center justify-center rounded-lg border border-border bg-card py-16 text-sm text-muted-foreground">
          <Loader2 className="mr-2 h-4 w-4 animate-spin" />
          Loading host process inventory...
        </div>
      ) : viewMode === "tree" ? (
        treeRoots.length === 0 ? (
          <div className="rounded-lg border border-border bg-card p-8 text-center space-y-2">
            <GitFork className="mx-auto h-6 w-6 text-muted-foreground" />
            <p className="text-sm font-medium text-foreground">
              No PID/PPID process tree data on this host
            </p>
            <p className="mx-auto max-w-md text-xs text-muted-foreground">
              Process trees come from Memory captures, EVTX 4688/Sysmon 1, or Defender monitored processes. Execution artifacts like Prefetch and SRUM appear in the Inventory view.
            </p>
          </div>
        ) : (
          <div className="rounded-lg border border-border bg-card p-3 space-y-1 overflow-x-auto">
            {treeRoots.map((node) => (
              <ProcessTreeItem
                key={node.key}
                node={node}
                depth={0}
                selectedId={selected?.id ?? null}
                onSelect={(row) => setSelected(row)}
              />
            ))}
          </div>
        )
      ) : (data?.processes?.length ?? 0) === 0 ? (
        <div className="rounded-lg border border-border bg-card p-10 text-center space-y-3">
          <Terminal className="mx-auto h-6 w-6 text-muted-foreground" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-foreground">No processes found</p>
            <p className="text-xs text-muted-foreground">
              {summary?.total === 0
                ? "Click Sync from ES to build this host's rolled-up process listing from parsed artifacts."
                : "Try clearing your search or filter pills."}
            </p>
          </div>
          {summary?.total === 0 ? (
            <Button
              type="button"
              size="sm"
              className="h-8 text-xs gap-1.5"
              disabled={syncing}
              onClick={() => void handleSync()}
            >
              {syncing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
              Sync from ES
            </Button>
          ) : null}
        </div>
      ) : (
        <div className="space-y-3">
          <div className="rounded-lg border border-border bg-card overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead
                    className="cursor-pointer text-xs uppercase tracking-wider"
                    onClick={() => setSort((s) => (s === "name" ? "-name" : "name"))}
                  >
                    Process & Path
                  </TableHead>
                  <TableHead className="text-xs uppercase tracking-wider">Sources</TableHead>
                  <TableHead
                    className="cursor-pointer text-xs uppercase tracking-wider text-right"
                    onClick={() => setSort("-execution_count")}
                  >
                    Runs
                  </TableHead>
                  <TableHead className="text-xs uppercase tracking-wider">Users</TableHead>
                  <TableHead
                    className="cursor-pointer text-xs uppercase tracking-wider whitespace-nowrap"
                    onClick={() => setSort("-last_seen")}
                  >
                    Last Seen
                  </TableHead>
                  <TableHead className="text-xs uppercase tracking-wider">Command Line</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data?.processes.map((proc) => {
                  const active = selected?.id === proc.id;
                  return (
                    <TableRow
                      key={proc.id}
                      {...{ [SHEET_SELECTABLE_ROW_ATTR]: "true" }}
                      onClick={() => setSelected(proc)}
                      className={cn(
                        "cursor-pointer",
                        active && "bg-violet-500/10 hover:bg-violet-500/15"
                      )}
                    >
                      <TableCell className="max-w-[300px] min-w-[200px]">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="truncate font-mono text-xs font-medium text-foreground">
                            {proc.name}
                          </span>
                          {proc.is_lolbin ? (
                            <Badge
                              variant="outline"
                              className="h-4 px-1 text-[10px] border-amber-500/40 bg-amber-500/15 text-amber-300 shrink-0"
                            >
                              LOLBin
                            </Badge>
                          ) : null}
                          {proc.tagged_malicious > 0 ? (
                            <Badge
                              variant="outline"
                              className="h-4 px-1 text-[10px] border-rose-500/40 bg-rose-500/15 text-rose-300 shrink-0"
                            >
                              M
                            </Badge>
                          ) : null}
                          {proc.detection_count > 0 ? (
                            <Badge
                              variant="outline"
                              className="h-4 px-1 text-[10px] border-orange-500/40 bg-orange-500/15 text-orange-300 shrink-0"
                            >
                              {proc.detection_count}
                            </Badge>
                          ) : null}
                        </div>
                        {proc.path ? (
                          <div
                            className="truncate font-mono text-[11px] text-muted-foreground"
                            title={proc.path}
                          >
                            {proc.path}
                          </div>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1 max-w-[220px]">
                          {proc.sources.map((src) => (
                            <Badge
                              key={src}
                              variant="outline"
                              className="h-5 px-1.5 text-[10px] font-normal whitespace-nowrap"
                            >
                              {sourceBadgeLabel(src)}
                            </Badge>
                          ))}
                        </div>
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">
                        {proc.execution_count.toLocaleString()}
                      </TableCell>
                      <TableCell className="max-w-[160px]">
                        {proc.users.length > 0 ? (
                          <span className="truncate block text-xs text-muted-foreground" title={proc.users.join(", ")}>
                            {proc.users[0]}
                            {proc.users.length > 1 ? ` +${proc.users.length - 1}` : ""}
                          </span>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-muted-foreground tabular-nums">
                        {formatUtcDateTime(proc.last_seen)}
                      </TableCell>
                      <TableCell className="max-w-[280px]">
                        {proc.command_lines.length > 0 ? (
                          <span
                            className="block truncate font-mono text-[11px] text-foreground/90"
                            title={proc.command_lines[0]}
                          >
                            {proc.command_lines[0]}
                          </span>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>

          {data && data.pagination.total_pages > 1 ? (
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span className="tabular-nums">
                Page {data.pagination.page} of {data.pagination.total_pages} ·{" "}
                {data.pagination.count.toLocaleString()} processes
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 px-2 text-xs"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  Prev
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 px-2 text-xs"
                  disabled={page >= data.pagination.total_pages}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          ) : null}
        </div>
      )}

      {/* Standard ResizableDetailSheet sidebar */}
      <ResizableDetailSheet
        open={selected !== null}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        storageKey="host-process-detail-width"
        resizeLabel="Resize process detail panel"
        closeLabel="Close process detail panel"
      >
        {selected ? (
          <div className="flex h-full min-h-0 flex-col">
            <div className="border-b border-border px-5 py-4 space-y-2">
              <div className="flex flex-wrap items-center gap-2 pr-6">
                <h3 className="font-mono text-base font-semibold text-foreground break-all">
                  {selected.name}
                </h3>
                {selected.is_lolbin ? (
                  <Badge
                    variant="outline"
                    className="h-5 px-1.5 text-[10px] border-amber-500/40 bg-amber-500/15 text-amber-300"
                  >
                    LOLBin
                  </Badge>
                ) : null}
                {selected.detection_count > 0 ? (
                  <Badge
                    variant="outline"
                    className="h-5 px-1.5 text-[10px] border-orange-500/40 bg-orange-500/15 text-orange-300"
                  >
                    {selected.detection_count} detections
                  </Badge>
                ) : null}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button asChild size="sm" className="h-7 gap-1.5 text-xs">
                  <Link href={buildHostSearchHref(orgId, esSystemName, selected.name)}>
                    <Search className="h-3 w-3" />
                    Hunt in Search
                  </Link>
                </Button>
                <span className="text-xs text-muted-foreground tabular-nums">
                  {selected.execution_count.toLocaleString()} observed runs
                </span>
              </div>
            </div>

            <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 space-y-5 text-xs">
              {selected.path ? (
                <section className="space-y-1">
                  <div className="flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    <span>Executable Path</span>
                    <button
                      type="button"
                      onClick={() => void handleCopy("path", selected.path)}
                      className="inline-flex items-center gap-1 hover:text-foreground"
                    >
                      {copiedKey === "path" ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      Copy
                    </button>
                  </div>
                  <p className="break-all rounded-md border border-border bg-muted/30 p-2 font-mono text-[11px] text-foreground">
                    {selected.path}
                  </p>
                </section>
              ) : null}

              <section className="grid grid-cols-2 gap-3 rounded-md border border-border bg-muted/20 p-3">
                <div>
                  <div className="text-[11px] text-muted-foreground">First Seen</div>
                  <div className="mt-0.5 tabular-nums text-foreground">
                    {formatUtcDateTime(selected.first_seen)}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-muted-foreground">Last Seen</div>
                  <div className="mt-0.5 tabular-nums text-foreground">
                    {formatUtcDateTime(selected.last_seen)}
                  </div>
                </div>
                {selected.publisher ? (
                  <div className="col-span-2">
                    <div className="text-[11px] text-muted-foreground">Publisher</div>
                    <div className="mt-0.5 text-foreground">{selected.publisher}</div>
                  </div>
                ) : null}
              </section>

              <section className="space-y-1.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  Evidence Sources
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {selected.sources.map((src) => (
                    <Badge key={src} variant="outline" className="text-[11px] tabular-nums">
                      {sourceBadgeLabel(src)}: {(selected.source_counts[src] ?? 0).toLocaleString()}
                    </Badge>
                  ))}
                </div>
              </section>

              {selected.sha256 || selected.sha1 || selected.md5 ? (
                <section className="space-y-1.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Hashes
                  </div>
                  <div className="space-y-1.5 rounded-md border border-border bg-muted/20 p-2.5 font-mono text-[11px]">
                    {selected.sha256 ? (
                      <div className="break-all">
                        <span className="text-muted-foreground">SHA-256: </span>
                        {selected.sha256}
                      </div>
                    ) : null}
                    {selected.sha1 ? (
                      <div className="break-all">
                        <span className="text-muted-foreground">SHA-1: </span>
                        {selected.sha1}
                      </div>
                    ) : null}
                    {selected.md5 ? (
                      <div className="break-all">
                        <span className="text-muted-foreground">MD5: </span>
                        {selected.md5}
                      </div>
                    ) : null}
                  </div>
                </section>
              ) : null}

              {selected.users.length > 0 ? (
                <section className="space-y-1.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Users ({selected.users.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {selected.users.map((u) => (
                      <Badge key={u} variant="outline" className="font-mono text-[11px]">
                        {u}
                      </Badge>
                    ))}
                  </div>
                </section>
              ) : null}

              {selected.parent_processes.length > 0 ? (
                <section className="space-y-1.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Parent Processes ({selected.parent_processes.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {selected.parent_processes.map((p) => (
                      <Badge key={p} variant="outline" className="font-mono text-[11px]">
                        {p}
                      </Badge>
                    ))}
                  </div>
                </section>
              ) : null}

              {selected.command_lines.length > 0 ? (
                <section className="space-y-1.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Observed Command Lines ({selected.command_lines.length})
                  </div>
                  <div className="space-y-2">
                    {selected.command_lines.map((cmd, idx) => (
                      <div
                        key={idx}
                        className="group relative rounded-md border border-border bg-muted/30 p-2.5 pr-9 font-mono text-[11px] text-foreground break-all"
                      >
                        {cmd}
                        <button
                          type="button"
                          aria-label="Copy command line"
                          onClick={() => void handleCopy(`cmd-${idx}`, cmd)}
                          className="absolute right-2 top-2 text-muted-foreground hover:text-foreground"
                        >
                          {copiedKey === `cmd-${idx}` ? (
                            <Check className="h-3.5 w-3.5" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </div>
                    ))}
                  </div>
                </section>
              ) : null}

              {selected.pid_instances.length > 0 ? (
                <section className="space-y-1.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    PID Instances ({selected.pid_instances.length})
                  </div>
                  <div className="space-y-1.5">
                    {selected.pid_instances.map((inst, idx) => (
                      <div
                        key={idx}
                        className="rounded-md border border-border bg-muted/20 p-2 space-y-1"
                      >
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                          <span className="font-semibold text-foreground">PID {inst.pid}</span>
                          {inst.ppid != null ? (
                            <span className="text-muted-foreground">
                              PPID {inst.ppid}
                              {inst.parent_name ? ` (${inst.parent_name})` : ""}
                            </span>
                          ) : null}
                          <Badge variant="outline" className="h-4 px-1 text-[10px]">
                            {sourceBadgeLabel(inst.source)}
                          </Badge>
                        </div>
                        {inst.created_time ? (
                          <div className="text-[11px] text-muted-foreground tabular-nums">
                            {formatUtcDateTime(inst.created_time)}
                          </div>
                        ) : null}
                      </div>
                    ))}
                  </div>
                </section>
              ) : null}
            </div>
          </div>
        ) : null}
      </ResizableDetailSheet>
    </div>
  );
}

function ProcessTreeItem({
  node,
  depth,
  selectedId,
  onSelect,
}: {
  node: TreeNode;
  depth: number;
  selectedId: number | null;
  onSelect: (row: HostProcessRow) => void;
}) {
  const [expanded, setExpanded] = React.useState(depth < 2);
  const hasChildren = node.children.length > 0;
  return (
    <div>
      <div
        {...{ [SHEET_SELECTABLE_ROW_ATTR]: "true" }}
        style={{ paddingLeft: `${depth * 20 + 8}px` }}
        onClick={() => onSelect(node.processRow)}
        className={cn(
          "flex items-center gap-2 rounded px-2 py-1.5 text-xs cursor-pointer hover:bg-muted/40",
          selectedId === node.processRow.id && "bg-violet-500/10"
        )}
      >
        {hasChildren ? (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setExpanded((v) => !v);
            }}
            className="text-muted-foreground hover:text-foreground shrink-0"
          >
            {expanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          </button>
        ) : (
          <span className="w-3.5 shrink-0" />
        )}
        <Badge variant="outline" className="h-4 px-1 font-mono text-[10px] shrink-0">
          {node.pid}
        </Badge>
        <span className="font-mono font-medium text-foreground shrink-0">{node.name}</span>
        <Badge variant="outline" className="h-4 px-1 text-[10px] shrink-0">
          {sourceBadgeLabel(node.source)}
        </Badge>
        {node.commandLine ? (
          <span className="truncate font-mono text-[11px] text-muted-foreground">
            {node.commandLine}
          </span>
        ) : null}
      </div>
      {hasChildren && expanded
        ? node.children.map((child) => (
            <ProcessTreeItem
              key={child.key}
              node={child}
              depth={depth + 1}
              selectedId={selectedId}
              onSelect={onSelect}
            />
          ))
        : null}
    </div>
  );
}
