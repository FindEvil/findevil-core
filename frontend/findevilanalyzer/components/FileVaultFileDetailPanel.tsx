"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { Check, Copy, Download, ExternalLink, Loader2 } from "lucide-react";
import { cn, formatBytes } from "@/lib/utils";
import { apiFetch } from "@/lib/api-client";
import type { FileVaultFileRow } from "@/components/FileVault";
import {
  fileVault4104FragmentSearchHref,
  fileVault4104PrimarySearchHref,
  parseFileVault4104Metadata,
} from "@/lib/filevault-4104-provenance";
import {
  fileVaultMftSearchHref,
  parseFileVaultMftMetadata,
} from "@/lib/filevault-mft-provenance";
import { isZoneIdentifierStream, parseMotwFromPreview } from "@/lib/motw";

const PREVIEW_MAX_FILE_BYTES = 256 * 1024;
const PREVIEW_LIMIT = 4096;

export interface FileVaultFileDetail extends FileVaultFileRow {
  metadata?: Record<string, unknown>;
  cloud_object_key?: string | null;
  storage_provider?: string | null;
}

export interface FileVaultPreview {
  size: number;
  preview_available: boolean;
  reason?: string;
  max_preview_file_bytes?: number;
  preview_bytes?: number;
  preview_limit?: number;
  truncated?: boolean;
  hex_lines?: string[];
  text_preview?: string | null;
  is_mostly_text?: boolean;
}

interface FileVaultFileDetailPanelProps {
  orgId: string;
  file: FileVaultFileRow;
  onDownload: (fileId: number, filename: string) => void;
}

function formatDate(value: string | null): string {
  if (!value) return "—";
  try {
    const d = new Date(value);
    if (Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1970) return "—";
    return d.toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" });
  } catch {
    return value;
  }
}

const EDR_SOURCES = new Set(["edr", "sentinelone", "falcon", "crowdstrike", "velociraptor"]);

function isEdrSource(source: string): boolean {
  return EDR_SOURCES.has((source || "").toLowerCase());
}

function sourceLabel(source: string): string {
  const key = source.toLowerCase();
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
  if (EDR_SOURCES.has(key)) return "border-violet-500/35 bg-violet-500/10 text-violet-300";
  if (key === "4104") return "border-teal-500/35 bg-teal-500/10 text-teal-300";
  if (key === "mft") return "border-blue-500/35 bg-blue-500/10 text-blue-300";
  if (key === "registry") return "border-amber-500/35 bg-amber-500/10 text-amber-300";
  return "border-border bg-muted/40 text-foreground/80";
}

function MetadataRow({
  label,
  value,
  copyValue,
}: {
  label: string;
  value: React.ReactNode;
  copyValue?: string | null;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    if (!copyValue) return;
    try {
      await navigator.clipboard.writeText(copyValue);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable outside HTTPS.
    }
  };

  return (
    <div className="grid grid-cols-[104px_1fr] items-start gap-2 text-xs">
      <span className="text-muted-foreground pt-0.5">{label}</span>
      <div className="flex items-start gap-1.5 min-w-0">
        <span className="break-all font-mono text-foreground">{value}</span>
        {copyValue ? (
          <button
            type="button"
            aria-label={`Copy ${label}`}
            onClick={() => void handleCopy()}
            className="rounded p-0.5 text-muted-foreground/70 hover:text-foreground hover:bg-muted transition-colors shrink-0"
          >
            {copied ? (
              <Check className="h-3 w-3 text-emerald-400" />
            ) : (
              <Copy className="h-3 w-3" />
            )}
          </button>
        ) : null}
      </div>
    </div>
  );
}

export function FileVaultFileDetailPanel({
  orgId,
  file,
  onDownload,
}: FileVaultFileDetailPanelProps) {
  const [detail, setDetail] = useState<FileVaultFileDetail | null>(null);
  const [preview, setPreview] = useState<FileVaultPreview | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(true);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [previewMode, setPreviewMode] = useState<"text" | "hex">("text");
  const [copiedPreview, setCopiedPreview] = useState(false);
  const [copiedPath, setCopiedPath] = useState(false);

  // Guard async fetches so rapidly clicking between rows never shows stale data.
  useEffect(() => {
    let cancelled = false;

    const loadDetail = async () => {
      setLoadingDetail(true);
      setError(null);
      try {
        const response = await apiFetch(
          `/api/organizations/${orgId}/filevault/files/${file.id}/`
        );
        if (!response.ok) throw new Error("Failed to load file details");
        const data = (await response.json()) as FileVaultFileDetail;
        if (!cancelled) setDetail(data);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load details");
        }
      } finally {
        if (!cancelled) setLoadingDetail(false);
      }
    };

    const loadPreview = async () => {
      if (file.size > PREVIEW_MAX_FILE_BYTES || file.status !== "available") {
        if (!cancelled) {
          setPreview({
            size: file.size,
            preview_available: false,
            reason:
              file.status !== "available"
                ? "file_not_available"
                : "file_exceeds_preview_max_bytes",
            max_preview_file_bytes: PREVIEW_MAX_FILE_BYTES,
          });
        }
        return;
      }

      setLoadingPreview(true);
      try {
        const response = await apiFetch(
          `/api/organizations/${orgId}/filevault/files/${file.id}/preview/?limit=${PREVIEW_LIMIT}`
        );
        if (!response.ok) throw new Error("Failed to load preview");
        const data = (await response.json()) as FileVaultPreview;
        if (!cancelled) {
          setPreview(data);
          setPreviewMode(
            isEdrSource(file.source)
              ? "hex"
              : data.is_mostly_text
                ? "text"
                : "hex"
          );
        }
      } catch (err) {
        if (!cancelled) {
          setPreview({
            size: file.size,
            preview_available: false,
            reason: err instanceof Error ? err.message : "preview_failed",
          });
        }
      } finally {
        if (!cancelled) setLoadingPreview(false);
      }
    };

    void loadDetail();
    void loadPreview();
    return () => {
      cancelled = true;
    };
  }, [file.id, file.size, file.source, file.status, orgId]);

  const row = detail ?? file;
  const canDownload = row.status === "available";
  const canPreview =
    row.size <= PREVIEW_MAX_FILE_BYTES && row.status === "available";

  const provenance4104 = useMemo(() => {
    if (row.source !== "4104") return null;
    return parseFileVault4104Metadata(detail?.metadata);
  }, [detail?.metadata, row.source]);

  const primaryEvtxHref = useMemo(() => {
    if (!provenance4104) return null;
    return fileVault4104PrimarySearchHref(orgId, provenance4104);
  }, [orgId, provenance4104]);

  const provenanceMft = useMemo(() => {
    if (row.source !== "mft") return null;
    return parseFileVaultMftMetadata(detail?.metadata, row.original_path);
  }, [detail?.metadata, row.original_path, row.source]);

  const mftSearchHref = useMemo(() => {
    if (!provenanceMft) return null;
    return fileVaultMftSearchHref(orgId, {
      host: row.system_name || row.host_name,
      basename: provenanceMft.original_basename,
      approxPath: provenanceMft.approx_host_path,
      referenceNumber: provenanceMft.reference_number,
    });
  }, [orgId, provenanceMft, row.host_name, row.system_name]);

  const motwSummary = useMemo(() => {
    if (!provenanceMft || !isZoneIdentifierStream(provenanceMft.stream_name)) {
      return null;
    }
    return parseMotwFromPreview({
      textPreview: preview?.text_preview,
      streamName: provenanceMft.stream_name,
    });
  }, [preview?.text_preview, provenanceMft]);

  const headerTitle =
    (row.source === "mft" && provenanceMft?.original_basename) || row.filename;
  const rawSubtitle =
    (row.source === "mft" &&
      (provenanceMft?.approx_host_path ||
        provenanceMft?.original_basename ||
        row.original_path)) ||
    row.original_path ||
    "";
  const headerSubtitle = rawSubtitle || "No original path";

  const previewTextToCopy =
    previewMode === "text"
      ? preview?.text_preview ?? ""
      : (preview?.hex_lines ?? []).join("\n");

  const handleCopyPath = async () => {
    if (!rawSubtitle) return;
    try {
      await navigator.clipboard.writeText(rawSubtitle);
      setCopiedPath(true);
      window.setTimeout(() => setCopiedPath(false), 1500);
    } catch {
      // Clipboard may be unavailable outside HTTPS.
    }
  };

  const handleCopyPreview = async () => {
    if (!previewTextToCopy) return;
    try {
      await navigator.clipboard.writeText(previewTextToCopy);
      setCopiedPreview(true);
      window.setTimeout(() => setCopiedPreview(false), 1500);
    } catch {
      // Clipboard may be unavailable outside HTTPS.
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* Compact sticky header */}
      <div className="border-b border-border px-5 py-4 shrink-0 space-y-2.5">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <SheetTitle className="truncate text-base font-semibold text-foreground">
                {headerTitle}
              </SheetTitle>
              <Badge
                variant="outline"
                className={cn(
                  "h-5 px-1.5 text-[10px] font-normal whitespace-nowrap",
                  sourceBadgeClass(row.source)
                )}
              >
                {sourceLabel(row.source)}
              </Badge>
              {row.status !== "available" && (
                <Badge variant="secondary" className="h-5 text-[10px] capitalize">
                  {row.status}
                </Badge>
              )}
            </div>
            <div className="flex items-center gap-1.5 min-w-0">
              <SheetDescription className="truncate text-xs text-muted-foreground font-mono">
                {headerSubtitle}
              </SheetDescription>
              {rawSubtitle ? (
                <button
                  type="button"
                  aria-label="Copy path"
                  onClick={() => void handleCopyPath()}
                  className="rounded p-0.5 text-muted-foreground/70 hover:text-foreground hover:bg-muted transition-colors shrink-0"
                >
                  {copiedPath ? (
                    <Check className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                </button>
              ) : null}
            </div>
          </div>
          <Button
            size="sm"
            variant="outline"
            className="h-8 shrink-0 text-xs gap-1.5"
            disabled={!canDownload}
            onClick={() => onDownload(row.id, row.filename)}
          >
            <Download className="h-3.5 w-3.5" />
            Download
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
          <span>
            Host:{" "}
            <span className="text-foreground">
              {(row.host_name || "—").replace(/^\d{14}-/, "")}
            </span>
          </span>
          <span className="tabular-nums">
            Size: <span className="text-foreground">{formatBytes(row.size)}</span>
          </span>
          <span className="tabular-nums">
            Collected:{" "}
            <span className="text-foreground">{formatDate(row.collected_at)}</span>
          </span>
        </div>
      </div>

      {error && (
        <div className="mx-5 mt-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {error}
        </div>
      )}

      {/* Single scrollable workspace: compact Hashes & Provenance on top, Preview right underneath */}
      <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-3.5">
        {motwSummary && (
          <div className="rounded-md border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 space-y-1.5">
            <h4 className="text-xs font-semibold text-rose-300">
              Mark of the Web (Zone.Identifier)
            </h4>
            <div className="space-y-1">
              {motwSummary.zoneId ? (
                <MetadataRow label="ZoneId" value={motwSummary.zoneId} />
              ) : null}
              {motwSummary.hostUrl ? (
                <MetadataRow
                  label="HostUrl"
                  value={motwSummary.hostUrl}
                  copyValue={motwSummary.hostUrl}
                />
              ) : null}
              {motwSummary.referrerUrl ? (
                <MetadataRow
                  label="ReferrerUrl"
                  value={motwSummary.referrerUrl}
                  copyValue={motwSummary.referrerUrl}
                />
              ) : null}
            </div>
          </div>
        )}

        {/* Compact Hashes card (Host, Source, Size, Collected live in the sticky header) */}
        <div className="rounded-md border border-border bg-muted/15 px-3.5 py-2.5 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
              Hashes
            </h3>
            {row.status !== "available" && (
              <Badge variant="secondary" className="h-5 text-[10px] capitalize">
                {row.status}
              </Badge>
            )}
          </div>
          <div className="space-y-1">
            <MetadataRow
              label="MD5"
              value={row.hash_md5 ?? "—"}
              copyValue={row.hash_md5}
            />
            <MetadataRow
              label="SHA256"
              value={row.hash_sha256 ?? "—"}
              copyValue={row.hash_sha256}
            />
          </div>
        </div>

        {loadingDetail && (
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
            Loading provenance metadata…
          </div>
        )}

        {row.source === "mft" && provenanceMft && (
          <div className="rounded-md border border-border bg-muted/15 px-3.5 py-2.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                MFT Provenance
              </h3>
              {mftSearchHref && (
                <Button asChild size="sm" variant="outline" className="h-7 px-2.5 text-[11px]">
                  <Link href={mftSearchHref} target="_blank" rel="noopener noreferrer">
                    <ExternalLink className="mr-1.5 h-3 w-3" />
                    {provenanceMft.reference_number
                      ? "View MFT document"
                      : "Search related MFT documents"}
                  </Link>
                </Button>
              )}
            </div>
            <div className="space-y-1">
              <MetadataRow
                label="Host path"
                value={provenanceMft.approx_host_path || "—"}
                copyValue={provenanceMft.approx_host_path}
              />
              <MetadataRow
                label="MFT ref"
                value={provenanceMft.reference_number || "—"}
                copyValue={provenanceMft.reference_number}
              />
              {provenanceMft.stream_name ? (
                <MetadataRow
                  label="ADS stream"
                  value={`${provenanceMft.stream_name}${
                    provenanceMft.stream_number != null
                      ? ` (#${provenanceMft.stream_number})`
                      : ""
                  }`}
                />
              ) : null}
              {provenanceMft.original_basename &&
              row.filename &&
              row.filename !== provenanceMft.original_basename ? (
                <MetadataRow label="Vault name" value={row.filename} />
              ) : null}
            </div>
            {!provenanceMft.reference_number && (
              <p className="text-[11px] text-muted-foreground leading-relaxed">
                This vault file was extracted before MFT reference embedding. Re-run FileVault scan
                to link by reference_number; basename search is used as a fallback and may match
                duplicates.
              </p>
            )}
          </div>
        )}

        {row.source === "4104" && provenance4104 && (
          <div className="rounded-md border border-border bg-muted/15 px-3.5 py-2.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                PowerShell 4104 Source Events
              </h3>
              {primaryEvtxHref && (
                <Button asChild size="sm" variant="outline" className="h-7 px-2.5 text-[11px]">
                  <Link href={primaryEvtxHref} target="_blank" rel="noopener noreferrer">
                    <ExternalLink className="mr-1.5 h-3 w-3" />
                    View EVTX document
                  </Link>
                </Button>
              )}
            </div>
            <div className="space-y-1">
              <MetadataRow
                label="ScriptBlockId"
                value={provenance4104.script_block_id || "—"}
                copyValue={provenance4104.script_block_id}
              />
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1">
                <MetadataRow
                  label="Reassembly"
                  value={provenance4104.reassembly_status || "—"}
                />
                <MetadataRow
                  label="Event time"
                  value={
                    provenance4104.event_time
                      ? formatDate(provenance4104.event_time)
                      : "—"
                  }
                />
              </div>
            </div>
            {(provenance4104.source_fragment_ids?.length ?? 0) > 0 && (
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 pt-0.5 text-[11px]">
                <span className="text-muted-foreground">Fragments:</span>
                {provenance4104.source_fragment_ids!.slice(0, 8).map((fid) => (
                  <Link
                    key={fid}
                    href={fileVault4104FragmentSearchHref(
                      orgId,
                      fid,
                      provenance4104.index || "evtx"
                    )}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-mono text-primary underline-offset-2 hover:underline"
                  >
                    {fid.length > 20 ? `${fid.slice(0, 12)}…${fid.slice(-6)}` : fid}
                  </Link>
                ))}
              </div>
            )}
          </div>
        )}

        {isEdrSource(row.source) && detail?.metadata ? (() => {
          const meta = detail.metadata;
          const providerLabel =
            String(meta.provider || meta.edr_platform || meta.tool || "").trim() ||
            sourceLabel(row.source);
          const threatId = meta.threat_id ? String(meta.threat_id) : null;
          const agentId = meta.agent_id ? String(meta.agent_id) : null;
          const jobId =
            meta.acquisition_job_id || meta.job_id
              ? String(meta.acquisition_job_id || meta.job_id)
              : null;
          const collectedBy =
            meta.collected_by || meta.requested_by
              ? String(meta.collected_by || meta.requested_by)
              : null;
          const hasStructured = Boolean(threatId || agentId || jobId || collectedBy || providerLabel);
          if (!hasStructured) return null;
          return (
            <div className="rounded-md border border-border bg-muted/15 px-3.5 py-2.5 space-y-2">
              <h3 className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                {row.source === "sentinelone"
                  ? "SentinelOne Threat File"
                  : "EDR Acquisition"}
              </h3>
              <div className="space-y-1">
                <MetadataRow label="Provider" value={providerLabel} />
                {threatId ? (
                  <MetadataRow label="Threat ID" value={threatId} copyValue={threatId} />
                ) : null}
                {agentId ? (
                  <MetadataRow label="Agent ID" value={agentId} copyValue={agentId} />
                ) : null}
                {jobId ? (
                  <MetadataRow label="Acquisition job" value={jobId} copyValue={jobId} />
                ) : null}
                {collectedBy ? (
                  <MetadataRow label="Collected by" value={collectedBy} />
                ) : null}
              </div>
              <p className="text-[11px] text-muted-foreground">
                Stored with a <span className="font-mono">.dontrun</span> name. Preview defaults
                to read-only hex and never executes the file.
              </p>
            </div>
          );
        })() : null}

        {!loadingDetail &&
          detail?.metadata &&
          Object.keys(detail.metadata).length > 0 &&
          row.source !== "4104" &&
          row.source !== "mft" &&
          !isEdrSource(row.source) && (
            <div className="rounded-md border border-border bg-muted/15 px-3.5 py-2.5 space-y-2">
              <h3 className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Extract Metadata
              </h3>
              <pre className="max-h-40 overflow-auto rounded-md border border-border bg-background p-3 font-mono text-xs">
                {JSON.stringify(detail.metadata, null, 2)}
              </pre>
            </div>
          )}

        {/* Preview directly underneath details */}
        <div className="space-y-2 pt-0.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
              Preview
            </h3>
            {canPreview && !loadingPreview && preview?.preview_available ? (
              <div className="flex flex-wrap items-center gap-2">
                {preview.truncated && (
                  <span className="text-[11px] text-muted-foreground tabular-nums">
                    First {formatBytes(preview.preview_bytes ?? 0)} of{" "}
                    {formatBytes(preview.size)}
                  </span>
                )}
                <div className="inline-flex rounded-md border border-border bg-muted/30 p-0.5">
                  <button
                    type="button"
                    onClick={() => setPreviewMode("text")}
                    className={cn(
                      "rounded px-2 py-0.5 text-[11px] font-medium transition-colors",
                      previewMode === "text"
                        ? "bg-background text-foreground shadow-sm"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    Text
                  </button>
                  <button
                    type="button"
                    onClick={() => setPreviewMode("hex")}
                    className={cn(
                      "rounded px-2 py-0.5 text-[11px] font-medium transition-colors",
                      previewMode === "hex"
                        ? "bg-background text-foreground shadow-sm"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    Hex
                  </button>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 px-2 text-xs gap-1"
                  disabled={!previewTextToCopy}
                  onClick={() => void handleCopyPreview()}
                >
                  {copiedPreview ? (
                    <Check className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  {copiedPreview ? "Copied" : "Copy"}
                </Button>
              </div>
            ) : null}
          </div>

          {!canPreview ? (
            <div className="rounded-md border border-border bg-muted/20 p-3.5 text-xs text-muted-foreground">
              {row.status !== "available"
                ? "Preview is unavailable until the file finishes processing."
                : `Preview is limited to files ≤ ${formatBytes(PREVIEW_MAX_FILE_BYTES)}. Download the file for offline inspection.`}
            </div>
          ) : loadingPreview ? (
            <div className="flex items-center justify-center gap-2 rounded-md border border-border bg-muted/10 py-10 text-xs text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin text-primary" />
              Loading preview…
            </div>
          ) : preview?.preview_available ? (
            previewMode === "hex" ? (
              <pre className="rounded-md border border-border bg-background p-3 font-mono text-xs leading-relaxed overflow-auto max-h-[48vh]">
                {(preview.hex_lines || []).join("\n")}
              </pre>
            ) : (
              <pre className="rounded-md border border-border bg-background p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words overflow-auto max-h-[48vh]">
                {preview.text_preview || "(no printable text in preview window)"}
              </pre>
            )
          ) : (
            <div className="rounded-md border border-border bg-muted/20 p-3.5 text-xs text-muted-foreground">
              Preview unavailable ({preview?.reason || "unknown"}).
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
