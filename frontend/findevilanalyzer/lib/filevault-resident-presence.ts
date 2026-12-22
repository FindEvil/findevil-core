/**
 * Batch FileVault presence for MFT resident streams keyed by host + reference_number.
 */

import { apiFetch } from '@/lib/api-client';

export type FileVaultResidentPresenceHit = {
  available: boolean;
  file_id: number;
  system_id: number;
  filename?: string;
  status?: string;
};

export type FileVaultResidentLookup = {
  host: string;
  reference_number: string;
};

/** Stable map key; must match Django `_filevault_resident_presence_key`. */
export function fileVaultResidentPresenceKey(
  host: string,
  referenceNumber: string
): string {
  return `${host.trim().toLowerCase()}::${referenceNumber.trim()}`;
}

export function orgFileVaultHref(
  orgId: string | number,
  opts: { systemId?: number | null; fileId?: number | null } = {}
): string {
  const qs = new URLSearchParams();
  if (opts.systemId != null && Number.isFinite(opts.systemId)) {
    qs.set('system_id', String(opts.systemId));
  }
  if (opts.fileId != null && Number.isFinite(opts.fileId)) {
    qs.set('file_id', String(opts.fileId));
  }
  const s = qs.toString();
  return `/organization/${orgId}/filevault${s ? `?${s}` : ''}`;
}

export async function fetchFileVaultResidentPresence(
  orgId: number,
  lookups: FileVaultResidentLookup[]
): Promise<Record<string, FileVaultResidentPresenceHit>> {
  const cleaned = lookups
    .map((l) => ({
      host: (l.host || '').trim(),
      reference_number: (l.reference_number || '').trim(),
    }))
    .filter((l) => l.host && l.reference_number);

  if (cleaned.length === 0) return {};

  const seen = new Set<string>();
  const unique: FileVaultResidentLookup[] = [];
  for (const item of cleaned) {
    const key = fileVaultResidentPresenceKey(item.host, item.reference_number);
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(item);
  }

  const chunkSize = 200;
  const out: Record<string, FileVaultResidentPresenceHit> = {};
  for (let i = 0; i < unique.length; i += chunkSize) {
    const slice = unique.slice(i, i + chunkSize);
    const res = await apiFetch(
      `/api/organizations/${orgId}/filevault/resident-presence/`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lookups: slice }),
      }
    );
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error((err as { error?: string }).error || res.statusText);
    }
    const data = (await res.json()) as {
      presence?: Record<string, FileVaultResidentPresenceHit>;
    };
    Object.assign(out, data.presence ?? {});
  }
  return out;
}
