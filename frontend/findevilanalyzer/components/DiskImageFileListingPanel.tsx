"use client";

import { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api-client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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
import { Checkbox } from "@/components/ui/checkbox";

export type FileListingRow = {
  id: number;
  organization_id: number;
  system_id: number;
  image_id: string;
  partition_index: number;
  entry_number: number;
  sequence: number;
  full_path: string;
  name: string;
  type: "file" | "folder" | string;
  size: number;
  is_deleted: boolean;
  created: string | null;
  modified: string | null;
  accessed: string | null;
  mft_modified: string | null;
  source: string;
};

type FileListingPage = {
  count: number;
  next: string | null;
  previous: string | null;
  page?: number;
  page_size?: number;
  results: FileListingRow[];
  has_file_listing: boolean;
};

const PAGE_SIZE = 50;

function formatBytes(size: number): string {
  if (!Number.isFinite(size) || size < 0) return "—";
  if (size < 1024) return `${size} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = size / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${units[unit]}`;
}

function formatTs(value: string | null): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " Z");
}

type Props = {
  systemId: number;
};

export function DiskImageFileListingPanel({ systemId }: Props) {
  const [rows, setRows] = useState<FileListingRow[]>([]);
  const [count, setCount] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [partition, setPartition] = useState<string>("all");
  const [pathPrefix, setPathPrefix] = useState("");
  const [nameQuery, setNameQuery] = useState("");
  const [deletedOnly, setDeletedOnly] = useState(false);

  const [draftPath, setDraftPath] = useState("");
  const [draftName, setDraftName] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: String(PAGE_SIZE),
      });
      if (partition !== "all") params.set("partition", partition);
      if (pathPrefix.trim()) params.set("path_prefix", pathPrefix.trim());
      if (nameQuery.trim()) params.set("name", nameQuery.trim());
      if (deletedOnly) params.set("deleted_only", "true");

      const res = await apiFetch(
        `/api/systems/${systemId}/file-listing/?${params.toString()}`
      );
      if (!res.ok) {
        throw new Error(`Failed to load file listing (${res.status})`);
      }
      const data = (await res.json()) as FileListingPage;
      setRows(data.results || []);
      setCount(data.count || 0);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load file listing");
      setRows([]);
      setCount(0);
    } finally {
      setLoading(false);
    }
  }, [systemId, page, partition, pathPrefix, nameQuery, deletedOnly]);

  useEffect(() => {
    void load();
  }, [load]);

  const totalPages = Math.max(1, Math.ceil(count / PAGE_SIZE));

  return (
    <div className="space-y-4" data-testid="disk-image-file-listing">
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1.5">
          <Label htmlFor="listing-partition">Partition</Label>
          <Select
            value={partition}
            onValueChange={(value) => {
              setPage(1);
              setPartition(value);
            }}
          >
            <SelectTrigger id="listing-partition" className="w-[8rem]">
              <SelectValue placeholder="All" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All</SelectItem>
              <SelectItem value="0">0</SelectItem>
              <SelectItem value="1">1</SelectItem>
              <SelectItem value="2">2</SelectItem>
              <SelectItem value="3">3</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-1.5 min-w-[12rem] flex-1">
          <Label htmlFor="listing-path">Folder path prefix</Label>
          <Input
            id="listing-path"
            className="font-mono"
            placeholder="/Windows"
            value={draftPath}
            onChange={(e) => setDraftPath(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                setPage(1);
                setPathPrefix(draftPath);
              }
            }}
          />
        </div>
        <div className="space-y-1.5 min-w-[10rem] flex-1">
          <Label htmlFor="listing-name">Name</Label>
          <Input
            id="listing-name"
            className="font-mono"
            placeholder="cmd.exe"
            value={draftName}
            onChange={(e) => setDraftName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                setPage(1);
                setNameQuery(draftName);
              }
            }}
          />
        </div>
        <div className="flex items-center gap-2 pb-2">
          <Checkbox
            id="listing-deleted"
            checked={deletedOnly}
            onCheckedChange={(checked) => {
              setPage(1);
              setDeletedOnly(checked === true);
            }}
          />
          <Label htmlFor="listing-deleted" className="font-normal">
            Deleted only
          </Label>
        </div>
        <Button
          type="button"
          variant="secondary"
          onClick={() => {
            setPage(1);
            setPathPrefix(draftPath);
            setNameQuery(draftName);
          }}
        >
          Apply filters
        </Button>
      </div>

      {error ? (
        <p className="text-sm text-destructive" role="alert">
          {error}
        </p>
      ) : null}

      <div className="rounded-md border border-border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-[4rem]">Part</TableHead>
              <TableHead>Full path</TableHead>
              <TableHead className="w-[8rem]">Name</TableHead>
              <TableHead className="w-[5rem]">Type</TableHead>
              <TableHead className="w-[6rem] text-right">Size</TableHead>
              <TableHead className="w-[6rem]">Deleted</TableHead>
              <TableHead className="w-[11rem]">Created</TableHead>
              <TableHead className="w-[11rem]">Modified</TableHead>
              <TableHead className="w-[11rem]">Accessed</TableHead>
              <TableHead className="w-[11rem]">MFT modified</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={10} className="text-muted-foreground">
                  Loading file listing…
                </TableCell>
              </TableRow>
            ) : rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={10} className="text-muted-foreground">
                  No files match these filters.
                </TableCell>
              </TableRow>
            ) : (
              rows.map((row) => (
                <TableRow
                  key={row.id}
                  className={row.is_deleted ? "bg-muted/40" : undefined}
                >
                  <TableCell className="font-mono tabular-nums">
                    {row.partition_index}
                  </TableCell>
                  <TableCell className="font-mono text-xs break-all">
                    {row.full_path}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{row.name}</TableCell>
                  <TableCell className="capitalize">{row.type}</TableCell>
                  <TableCell className="text-right font-mono tabular-nums">
                    {row.type === "folder" ? "—" : formatBytes(row.size)}
                  </TableCell>
                  <TableCell>
                    {row.is_deleted ? (
                      <Badge variant="destructive">Deleted</Badge>
                    ) : (
                      <span className="text-muted-foreground text-xs">—</span>
                    )}
                  </TableCell>
                  <TableCell className="font-mono text-xs whitespace-nowrap">
                    {formatTs(row.created)}
                  </TableCell>
                  <TableCell className="font-mono text-xs whitespace-nowrap">
                    {formatTs(row.modified)}
                  </TableCell>
                  <TableCell className="font-mono text-xs whitespace-nowrap">
                    {formatTs(row.accessed)}
                  </TableCell>
                  <TableCell className="font-mono text-xs whitespace-nowrap">
                    {formatTs(row.mft_modified)}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      <div className="flex items-center justify-between gap-3 text-sm text-muted-foreground">
        <span>
          {count === 0
            ? "0 rows"
            : `Showing ${(page - 1) * PAGE_SIZE + 1}–${Math.min(page * PAGE_SIZE, count)} of ${count}`}
        </span>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={page <= 1 || loading}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
          >
            Previous
          </Button>
          <span className="tabular-nums">
            Page {page} / {totalPages}
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={page >= totalPages || loading}
            onClick={() => setPage((p) => p + 1)}
          >
            Next
          </Button>
        </div>
      </div>
    </div>
  );
}
