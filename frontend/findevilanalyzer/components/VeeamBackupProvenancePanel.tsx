"use client";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export type VeeamMftProvenance = {
  partition_index: number;
  partition_offset: number;
  inner_path: string;
  disk_stream_sha256: string;
};

export type VeeamBackupProvenance = {
  file_name: string;
  size_bytes: number;
  sha256: string;
  format_version: number;
  metadata_checksum_verified: boolean;
  machine_name: string;
  mft_sources: VeeamMftProvenance[];
};

function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} KiB`;
  if (value < 1024 ** 3) return `${(value / 1024 ** 2).toFixed(1)} MiB`;
  return `${(value / 1024 ** 3).toFixed(2)} GiB`;
}

type Props = {
  provenance: VeeamBackupProvenance;
};

export function VeeamBackupProvenancePanel({ provenance }: Props) {
  return (
    <Card className="border-border bg-muted/30" data-testid="veeam-backup-provenance">
      <CardHeader className="pb-3">
        <CardTitle className="text-base font-semibold">Veeam backup provenance</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <dl className="grid gap-2 sm:grid-cols-2">
          <div>
            <dt className="text-muted-foreground">Backup file</dt>
            <dd className="font-mono text-xs break-all">{provenance.file_name}</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Size</dt>
            <dd>{formatBytes(provenance.size_bytes)}</dd>
          </div>
          <div className="sm:col-span-2">
            <dt className="text-muted-foreground">SHA-256 (uploaded)</dt>
            <dd className="font-mono text-xs break-all">{provenance.sha256}</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Format version</dt>
            <dd>{provenance.format_version}</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Metadata checksums</dt>
            <dd>{provenance.metadata_checksum_verified ? "Verified" : "Not verified"}</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Backed-up machine</dt>
            <dd>{provenance.machine_name || "—"}</dd>
          </div>
        </dl>
        {provenance.mft_sources.length > 0 ? (
          <div className="space-y-2">
            <p className="text-muted-foreground font-medium">$MFT sources</p>
            <ul className="space-y-3">
              {provenance.mft_sources.map((row) => (
                <li
                  key={`p${row.partition_index}-${row.partition_offset}`}
                  className="rounded-md border border-border bg-background p-3 font-mono text-xs space-y-1"
                >
                  <div>
                    Partition {row.partition_index} @ offset {row.partition_offset}
                  </div>
                  <div className="break-all text-muted-foreground">
                    Inner disk: {row.inner_path || "—"}
                  </div>
                  <div className="break-all">Disk stream SHA-256: {row.disk_stream_sha256 || "—"}</div>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}