/**
 * Provenance helpers for FileVault source=mft rows (resident stream extract).
 */

import { orgSearchHref } from '@/lib/org-search-href';

export type FileVaultMftMetadata = {
  scratch_name?: string;
  sanitized_path?: string;
  approx_host_path?: string;
  original_basename?: string;
  stream_name?: string;
  stream_number?: number;
  display_filename?: string;
  /** MFT entry-sequence, e.g. `121363-21` — unique deep-link key. */
  reference_number?: string;
  index?: string;
};

export function parseFileVaultMftMetadata(
  metadata: Record<string, unknown> | null | undefined,
  originalPath?: string | null
): FileVaultMftMetadata | null {
  const meta = metadata && typeof metadata === 'object' ? metadata : {};
  const approxFromMeta =
    typeof meta.approx_host_path === 'string' && meta.approx_host_path.trim()
      ? meta.approx_host_path.trim()
      : '';
  const sanitized =
    (typeof meta.sanitized_path === 'string' && meta.sanitized_path) ||
    (originalPath && String(originalPath).trim()) ||
    '';
  // Prefer stored host path; only underscore→backslash for legacy flat extracts.
  const approx =
    approxFromMeta ||
    (sanitized
      ? /[/\\]/.test(sanitized)
        ? sanitized.replace(/\//g, '\\')
        : sanitized.replace(/_/g, '\\')
      : '');
  const basename =
    (typeof meta.original_basename === 'string' && meta.original_basename) ||
    '';
  const referenceNumber =
    typeof meta.reference_number === 'string' && meta.reference_number.trim()
      ? meta.reference_number.trim()
      : undefined;
  if (
    !sanitized &&
    !approx &&
    !basename &&
    !referenceNumber &&
    !meta.scratch_name
  ) {
    return null;
  }
  return {
    scratch_name:
      typeof meta.scratch_name === 'string' ? meta.scratch_name : undefined,
    sanitized_path: sanitized || undefined,
    approx_host_path: approx || undefined,
    original_basename: basename || undefined,
    stream_name:
      typeof meta.stream_name === 'string' ? meta.stream_name : undefined,
    stream_number:
      typeof meta.stream_number === 'number' ? meta.stream_number : undefined,
    display_filename:
      typeof meta.display_filename === 'string'
        ? meta.display_filename
        : undefined,
    reference_number: referenceNumber,
    index: typeof meta.index === 'string' ? meta.index : 'mft',
  };
}

/**
 * Search MFT index by `reference_number` (preferred) — unique across same filenames.
 * Falls back to basename query only when no reference is available (legacy extracts).
 */
export function fileVaultMftSearchHref(
  orgId: string | number,
  opts: {
    host?: string | null;
    basename?: string | null;
    approxPath?: string | null;
    referenceNumber?: string | null;
  }
): string | null {
  const ref = (opts.referenceNumber || '').trim();
  if (ref) {
    return orgSearchHref(orgId, {
      host: opts.host || undefined,
      params: {
        index: 'mft',
        df: JSON.stringify([{ f: 'reference_number', op: 'eq', v: ref }]),
      },
    });
  }
  const q =
    (opts.basename || '').trim() ||
    (opts.approxPath || '').split(/[/\\]/).pop()?.trim() ||
    '';
  if (!q) return null;
  return orgSearchHref(orgId, {
    q,
    host: opts.host || undefined,
    params: { index: 'mft' },
  });
}
