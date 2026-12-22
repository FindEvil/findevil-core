"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  ChevronRight,
  FileArchive,
  Folder,
  HardDrive,
  Loader2,
  RefreshCw,
  Search,
  Settings,
  X,
} from "lucide-react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { apiFetch } from "@/lib/api-client";
import {
  formatIntakeBytes,
  intakeBucketObjectsEndpoint,
  intakeBucketsEndpoint,
  intakeObjectKindLabel,
  type IntakeBrowseObject,
  type IntakeBrowseResponse,
  type IntakeBucketRow,
} from "@/lib/intake-catalog";
import { cn } from "@/lib/utils";
import {
  offlineOverallProgress,
  offlineProgressLabel,
  packageFilename,
  type OfflinePackage,
} from "./types";

const IN_FLIGHT_PHASES = new Set([
  "uploading",
  "stored",
  "queued",
  "preparing_archive",
  "unzipping",
  "extracting_image",
  "reading_host_details",
]);

interface CloudBucketBrowseStepProps {
  organizationId: number;
  packages: OfflinePackage[];
  busy: boolean;
  singleSelect?: boolean;
  nowMs: number;
  onToggleObject: (bucketId: number, obj: IntakeBrowseObject) => void;
  onRemovePackage: (packageId: string) => void;
  onRetryPackage: (pkg: OfflinePackage) => void;
}

function formatLastModified(raw: string | null): string {
  if (!raw) return "—";
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return raw;
  return parsed.toLocaleString();
}

export function CloudBucketBrowseStep({
  organizationId,
  packages,
  busy,
  singleSelect = false,
  nowMs,
  onToggleObject,
  onRemovePackage,
  onRetryPackage,
}: CloudBucketBrowseStepProps) {
  const [buckets, setBuckets] = useState<IntakeBucketRow[]>([]);
  const [bucketsLoading, setBucketsLoading] = useState(true);
  const [bucketsError, setBucketsError] = useState("");
  const [selectedBucketId, setSelectedBucketId] = useState<string>("");

  const [prefix, setPrefix] = useState("");
  const [search, setSearch] = useState("");
  const [browse, setBrowse] = useState<IntakeBrowseResponse | null>(null);
  const [browseLoading, setBrowseLoading] = useState(false);
  const [browseError, setBrowseError] = useState("");
  const [loadingMore, setLoadingMore] = useState(false);

  const loadBuckets = useCallback(async () => {
    setBucketsLoading(true);
    setBucketsError("");
    try {
      const res = await apiFetch(intakeBucketsEndpoint(organizationId));
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || "Failed to load intake buckets.");
      }
      const data = await res.json();
      const rows = (data.results ?? []) as IntakeBucketRow[];
      setBuckets(rows);
      setSelectedBucketId((prev) => {
        if (prev && rows.some((row) => String(row.id) === prev)) {
          return prev;
        }
        return rows[0] ? String(rows[0].id) : "";
      });
    } catch (err) {
      setBucketsError(err instanceof Error ? err.message : "Failed to load intake buckets.");
    } finally {
      setBucketsLoading(false);
    }
  }, [organizationId]);

  useEffect(() => {
    void loadBuckets();
  }, [loadBuckets]);

  const fetchObjects = useCallback(
    async (
      bucketId: string,
      targetPrefix: string,
      options?: { continuationToken?: string | null; append?: boolean }
    ) => {
      if (!bucketId) return;
      const append = Boolean(options?.append);
      if (append) {
        setLoadingMore(true);
      } else {
        setBrowseLoading(true);
      }
      setBrowseError("");
      try {
        const params = new URLSearchParams();
        if (targetPrefix) params.set("prefix", targetPrefix);
        if (options?.continuationToken) {
          params.set("continuation_token", options.continuationToken);
        }
        const qs = params.toString();
        const url = `${intakeBucketObjectsEndpoint(organizationId, bucketId)}${
          qs ? `?${qs}` : ""
        }`;
        const res = await apiFetch(url);
        const body = (await res.json().catch(() => ({}))) as Partial<IntakeBrowseResponse> & {
          error?: string;
        };
        if (!res.ok) {
          throw new Error(body.error || "Failed to list objects in bucket.");
        }
        const page = body as IntakeBrowseResponse;
        setBrowse((prev) =>
          append && prev
            ? {
                ...page,
                folders: prev.folders,
                objects: [...prev.objects, ...page.objects],
              }
            : page
        );
      } catch (err) {
        setBrowseError(err instanceof Error ? err.message : "Failed to browse bucket.");
        if (!append) {
          setBrowse(null);
        }
      } finally {
        setBrowseLoading(false);
        setLoadingMore(false);
      }
    },
    [organizationId]
  );

  useEffect(() => {
    if (!selectedBucketId) {
      setBrowse(null);
      return;
    }
    void fetchObjects(selectedBucketId, prefix);
  }, [selectedBucketId, prefix, fetchObjects]);

  const handleSelectBucket = (nextId: string) => {
    setSelectedBucketId(nextId);
    setPrefix("");
    setSearch("");
  };

  const breadcrumbs = useMemo(() => {
    const clean = prefix.replace(/^\/+|\/+$/g, "");
    if (!clean) return [];
    const parts = clean.split("/");
    return parts.map((segment, index) => ({
      label: segment,
      prefix: `${parts.slice(0, index + 1).join("/")}/`,
    }));
  }, [prefix]);

  const filteredFolders = useMemo(() => {
    const folders = browse?.folders ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return folders;
    return folders.filter((f) => f.name.toLowerCase().includes(q));
  }, [browse?.folders, search]);

  const filteredObjects = useMemo(() => {
    const objects = browse?.objects ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return objects;
    return objects.filter((o) => o.name.toLowerCase().includes(q));
  }, [browse?.objects, search]);

  const selectedKeysForBucket = useMemo(() => {
    const set = new Set<string>();
    const numericBucketId = Number(selectedBucketId);
    for (const pkg of packages) {
      if (pkg.cloudSource && pkg.cloudSource.bucketId === numericBucketId) {
        set.add(pkg.cloudSource.objectKey);
      }
    }
    return set;
  }, [packages, selectedBucketId]);

  if (bucketsLoading) {
    return (
      <div className="flex items-center justify-center gap-2 py-10 text-sm text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading connected buckets…
      </div>
    );
  }

  if (bucketsError) {
    return (
      <Alert variant="destructive">
        <AlertDescription>{bucketsError}</AlertDescription>
      </Alert>
    );
  }

  if (buckets.length === 0) {
    return (
      <div className="rounded-lg border p-6 text-center space-y-3">
        <p className="text-sm font-medium">No cloud intake buckets connected yet</p>
        <p className="text-sm text-muted-foreground max-w-md mx-auto">
          Add a read-only AWS S3, OCI Object Storage, or Google Cloud Storage bucket in
          Organization Settings to browse and import client collections or disk images.
        </p>
        <Button asChild variant="outline" size="sm">
          <Link href={`/organization/${organizationId}/settings?section=storage`}>
            <Settings className="mr-2 h-4 w-4" />
            Configure intake bucket
          </Link>
        </Button>
      </div>
    );
  }

  const numericBucketId = Number(selectedBucketId);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-3">
        <div className="w-full sm:w-64 space-y-1.5">
          <Label htmlFor="cloud-intake-bucket-select">Intake bucket</Label>
          <Select
            value={selectedBucketId}
            onValueChange={handleSelectBucket}
            disabled={busy}
          >
            <SelectTrigger id="cloud-intake-bucket-select">
              <SelectValue placeholder="Select bucket" />
            </SelectTrigger>
            <SelectContent>
              {buckets.map((b) => (
                <SelectItem key={b.id} value={String(b.id)}>
                  {b.name || b.provider_display || b.provider}
                  {b.config?.bucket ? ` (${b.config.bucket})` : ""}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <div className="flex-1 min-w-[200px] space-y-1.5">
          <Label htmlFor="cloud-intake-search">Filter</Label>
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              id="cloud-intake-search"
              placeholder="Filter files or folders…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-8"
            />
          </div>
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={!selectedBucketId || browseLoading}
          onClick={() => void fetchObjects(selectedBucketId, prefix)}
        >
          <RefreshCw className={cn("mr-1.5 h-4 w-4", browseLoading && "animate-spin")} />
          Refresh
        </Button>
      </div>

      {/* Breadcrumbs */}
      <div className="flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
        <button
          type="button"
          className="font-medium hover:text-foreground underline-offset-2 hover:underline"
          onClick={() => setPrefix("")}
          disabled={browseLoading}
        >
          Bucket root
        </button>
        {breadcrumbs.map((crumb) => (
          <span key={crumb.prefix} className="inline-flex items-center gap-1">
            <ChevronRight className="h-3.5 w-3.5" />
            <button
              type="button"
              className="font-medium hover:text-foreground underline-offset-2 hover:underline"
              onClick={() => setPrefix(crumb.prefix)}
              disabled={browseLoading}
            >
              {crumb.label}
            </button>
          </span>
        ))}
      </div>

      {browseError && (
        <Alert variant="destructive">
          <AlertDescription>{browseError}</AlertDescription>
        </Alert>
      )}

      <div className="rounded-md border max-h-72 overflow-y-auto">
        {browseLoading ? (
          <div className="flex items-center justify-center gap-2 py-10 text-sm text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" /> Listing bucket contents…
          </div>
        ) : filteredFolders.length === 0 && filteredObjects.length === 0 ? (
          <p className="py-8 text-center text-sm text-muted-foreground">
            No matching folders or files under this prefix.
          </p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-10" />
                <TableHead>Name</TableHead>
                <TableHead className="w-32">Type</TableHead>
                <TableHead className="w-28 text-right">Size</TableHead>
                <TableHead className="w-44">Modified</TableHead>
                <TableHead className="w-36">Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredFolders.map((folder) => (
                <TableRow
                  key={`folder-${folder.prefix}`}
                  className="cursor-pointer hover:bg-muted/50"
                  onClick={() => setPrefix(folder.prefix)}
                >
                  <TableCell />
                  <TableCell className="font-medium">
                    <span className="inline-flex items-center gap-2">
                      <Folder className="h-4 w-4 text-primary shrink-0" />
                      {folder.name}/
                    </span>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">Folder</TableCell>
                  <TableCell className="text-right text-xs text-muted-foreground">—</TableCell>
                  <TableCell className="text-xs text-muted-foreground">—</TableCell>
                  <TableCell />
                </TableRow>
              ))}

              {filteredObjects.map((obj) => {
                const selected = selectedKeysForBucket.has(obj.key);
                const disabled = !obj.importable || obj.exceeds_cap || busy;
                const Icon = obj.kind === "disk_image" ? HardDrive : FileArchive;
                return (
                  <TableRow
                    key={obj.key}
                    className={cn(
                      !disabled && "cursor-pointer",
                      selected && "bg-primary/5"
                    )}
                    onClick={() => {
                      if (!disabled) {
                        onToggleObject(numericBucketId, obj);
                      }
                    }}
                  >
                    <TableCell onClick={(e) => e.stopPropagation()}>
                      <Checkbox
                        checked={selected}
                        disabled={disabled}
                        aria-label={`Select ${obj.name}`}
                        onCheckedChange={() => {
                          if (!disabled) {
                            onToggleObject(numericBucketId, obj);
                          }
                        }}
                      />
                    </TableCell>
                    <TableCell>
                      <span
                        className={cn(
                          "inline-flex items-center gap-2 font-medium text-sm",
                          !obj.importable && "text-muted-foreground"
                        )}
                      >
                        <Icon className="h-4 w-4 shrink-0 text-muted-foreground" />
                        <span className="truncate max-w-[260px]" title={obj.name}>
                          {obj.name}
                        </span>
                      </span>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="text-xs font-normal">
                        {intakeObjectKindLabel(obj.kind)}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs">
                      {formatIntakeBytes(obj.size_bytes)}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {formatLastModified(obj.last_modified)}
                    </TableCell>
                    <TableCell>
                      {obj.exceeds_cap ? (
                        <Badge variant="destructive" className="text-xs font-normal">
                          Exceeds limit
                        </Badge>
                      ) : obj.already_imported ? (
                        <Badge variant="secondary" className="text-xs font-normal">
                          Already imported
                        </Badge>
                      ) : !obj.importable ? (
                        <span className="text-xs text-muted-foreground">Skipped</span>
                      ) : null}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </div>

      {browse?.is_truncated && browse.next_continuation_token ? (
        <div className="flex justify-center">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={loadingMore}
            onClick={() =>
              void fetchObjects(selectedBucketId, prefix, {
                continuationToken: browse.next_continuation_token,
                append: true,
              })
            }
          >
            {loadingMore && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Load more
          </Button>
        </div>
      ) : null}

      {singleSelect ? (
        <p className="text-xs text-muted-foreground">
          Select one evidence package or disk image to add to this host.
        </p>
      ) : (
        <p className="text-xs text-muted-foreground">
          Select one or more triage archives or disk images. Each selected item pulls server-side
          into its own host for confirmation before parsing.
        </p>
      )}

      {packages.length > 0 && (
        <ul className="space-y-3">
          {packages.map((pkg) => (
            <li key={pkg.id} className="rounded-lg border p-3 space-y-2">
              <div className="flex items-center justify-between gap-2 text-sm">
                <span className="font-medium truncate">{packageFilename(pkg)}</span>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-xs text-muted-foreground">
                    {offlineProgressLabel(pkg, { nowMs })}
                  </span>
                  {(pkg.phase === "pending" || pkg.phase === "error") && !busy && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="h-6 w-6 p-0"
                      onClick={() => onRemovePackage(pkg.id)}
                      aria-label={`Remove ${packageFilename(pkg)}`}
                    >
                      <X className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </div>
              </div>
              {IN_FLIGHT_PHASES.has(pkg.phase) && (
                <Progress value={offlineOverallProgress(pkg)} className="h-2" />
              )}
              {pkg.error && <p className="text-xs text-destructive">{pkg.error}</p>}
              {pkg.phase === "error" && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onClick={() => onRetryPackage(pkg)}
                >
                  Retry
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
