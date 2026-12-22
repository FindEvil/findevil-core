/**
 * Provenance helpers for FileVault source=4104 rows.
 */

import { orgSearchHref } from '@/lib/org-search-href';

export type FileVault4104Metadata = {
  script_block_id?: string;
  reassembly_status?: string;
  reassembled_doc_id?: string;
  index?: string;
  source_fragment_ids?: string[];
  event_time?: string;
  original_time?: string;
  path?: string;
};

export function parseFileVault4104Metadata(
  metadata: Record<string, unknown> | null | undefined
): FileVault4104Metadata | null {
  if (!metadata || typeof metadata !== 'object') return null;
  const scriptBlockId = metadata.script_block_id;
  if (typeof scriptBlockId !== 'string' || !scriptBlockId.trim()) {
    // Still useful if only doc ids present
  }
  const fragmentRaw = metadata.source_fragment_ids;
  const fragments = Array.isArray(fragmentRaw)
    ? fragmentRaw.filter((x): x is string => typeof x === 'string' && !!x.trim())
    : [];
  return {
    script_block_id:
      typeof scriptBlockId === 'string' ? scriptBlockId : undefined,
    reassembly_status:
      typeof metadata.reassembly_status === 'string'
        ? metadata.reassembly_status
        : undefined,
    reassembled_doc_id:
      typeof metadata.reassembled_doc_id === 'string'
        ? metadata.reassembled_doc_id
        : undefined,
    index: typeof metadata.index === 'string' ? metadata.index : 'evtx',
    source_fragment_ids: fragments,
    event_time:
      typeof metadata.event_time === 'string'
        ? metadata.event_time
        : typeof metadata.original_time === 'string'
          ? metadata.original_time
          : undefined,
    original_time:
      typeof metadata.original_time === 'string'
        ? metadata.original_time
        : undefined,
    path: typeof metadata.path === 'string' ? metadata.path : undefined,
  };
}

/** Primary EVTX Search deep-link for a vaulted 4104 script. */
export function fileVault4104PrimarySearchHref(
  orgId: string | number,
  metadata: FileVault4104Metadata
): string | null {
  const docId =
    (metadata.reassembled_doc_id || '').trim() ||
    (metadata.source_fragment_ids?.[0] || '').trim();
  if (!docId) return null;
  const index = (metadata.index || 'evtx').trim() || 'evtx';
  return orgSearchHref(orgId, {
    params: {
      index,
      doc_id: docId,
      df: JSON.stringify([{ f: '_id', op: 'eq', v: docId }]),
    },
  });
}

export function fileVault4104FragmentSearchHref(
  orgId: string | number,
  fragmentId: string,
  index = 'evtx'
): string {
  const id = fragmentId.trim();
  return orgSearchHref(orgId, {
    params: {
      index: index || 'evtx',
      doc_id: id,
      df: JSON.stringify([{ f: '_id', op: 'eq', v: id }]),
    },
  });
}
