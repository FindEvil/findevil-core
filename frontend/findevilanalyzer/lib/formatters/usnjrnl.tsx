import React from 'react';
import { ArtifactSource, DetailFormatter, getUnmappedFields } from './types';
import { FileText } from 'lucide-react';

// OCSF File System Activity activity_id to label (1.7.0)
const ACTIVITY_LABELS: Record<number, string> = {
  1: 'Create',
  2: 'Read',
  3: 'Update',
  4: 'Delete',
  5: 'Rename',
  6: 'Set Attributes',
  7: 'Set Security',
  8: 'Get Attributes',
  9: 'Get Security',
  10: 'Encrypt',
  11: 'Decrypt',
  12: 'Mount',
  13: 'Unmount',
  14: 'Open',
  99: 'Other',
};

/** Enrichment statuses from `unmapped.path_status` (USN × MFT join). */
export type UsnPathStatus =
  | 'resolved'
  | 'stale'
  | 'parent_not_found'
  | 'no_mft'
  | 'unknown';

export const PATH_AS_OF_MFT_LABEL = 'path as of MFT collection';
export const PATH_MAY_BE_STALE_LABEL = 'path may be stale';

export interface UsnPathDisplay {
  status: UsnPathStatus;
  /** Path string shown to the analyst (full path when resolved; basename otherwise). */
  displayPath: string;
  /** True when status is resolved — show PATH_AS_OF_MFT_LABEL. */
  showAsOfMftLabel: boolean;
  /** True when status is stale — show PATH_MAY_BE_STALE_LABEL marker. */
  showStaleMarker: boolean;
}

function basenameOnly(pathOrName: string): string {
  const normalized = pathOrName.replace(/\\/g, '/');
  const parts = normalized.split('/').filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1]! : pathOrName || '—';
}

function normalizePathStatus(raw: unknown): UsnPathStatus {
  if (raw === 'resolved' || raw === 'stale' || raw === 'parent_not_found' || raw === 'no_mft') {
    return raw;
  }
  return 'unknown';
}

/**
 * Resolve how a USN hit should show its path after MFT enrichment.
 * Spec (#368): full path + "path as of MFT collection" when resolved;
 * basename + visible "path may be stale" when stale; basename only for
 * parent_not_found / no_mft.
 */
export function usnPathDisplayFromSource(
  source: ArtifactSource | Record<string, unknown> | null | undefined
): UsnPathDisplay {
  if (!source) {
    return {
      status: 'unknown',
      displayPath: '—',
      showAsOfMftLabel: false,
      showStaleMarker: false,
    };
  }

  const data = (source as { _source?: ArtifactSource })._source ?? (source as ArtifactSource);
  const unmapped = getUnmappedFields(data);
  const status = normalizePathStatus(unmapped.path_status);

  const rawName = data.file?.name ?? unmapped.filename ?? data.filename;
  const name =
    rawName != null && String(rawName).trim() !== '' ? String(rawName) : '—';
  const rawPath =
    data.file?.path != null && String(data.file.path).trim() !== ''
      ? String(data.file.path)
      : typeof data.path === 'string'
        ? data.path
        : '';
  const filePath = rawPath.trim();

  if (status === 'resolved') {
    const full = filePath || name;
    return {
      status,
      displayPath: full,
      showAsOfMftLabel: true,
      showStaleMarker: false,
    };
  }

  // stale / parent_not_found / no_mft / unknown: basename only (never a guessed full path)
  const displayPath = name !== '—' ? name : filePath ? basenameOnly(filePath) : '—';
  return {
    status,
    displayPath,
    showAsOfMftLabel: false,
    showStaleMarker: status === 'stale',
  };
}

export const usnjrnlFormatter: DetailFormatter = {
  icon: React.createElement(FileText, { className: 'h-4 w-4 text-purple-500' }),
  format: (source) => {
    if (!source) return null;

    const data = (source._source as ArtifactSource | undefined) ?? source;
    const unmapped = getUnmappedFields(data);
    const pathDisplay = usnPathDisplayFromSource(data);

    const reason =
      String(unmapped.reason ?? data.reason ?? '') ||
      (typeof data.activity_id === 'number'
        ? (ACTIVITY_LABELS[data.activity_id] ?? `Activity ${data.activity_id}`)
        : '—');

    return React.createElement(
      'div',
      { className: 'flex flex-col gap-1' },
      React.createElement(
        'div',
        { className: 'flex items-center gap-2 flex-wrap' },
        React.createElement(FileText, {
          className: 'w-4 h-4 min-w-4 min-h-4 text-purple-500',
        }),
        React.createElement(
          'span',
          { className: 'font-medium font-mono break-all' },
          pathDisplay.displayPath
        ),
        pathDisplay.showStaleMarker &&
          React.createElement(
            'span',
            {
              className:
                'bg-amber-100 text-amber-900 dark:bg-amber-950/50 dark:text-amber-200 px-2 py-0.5 rounded text-xs font-medium',
              title: PATH_MAY_BE_STALE_LABEL,
              'data-testid': 'usn-path-stale-marker',
            },
            PATH_MAY_BE_STALE_LABEL
          )
      ),
      pathDisplay.showAsOfMftLabel &&
        React.createElement(
          'div',
          {
            className: 'text-xs text-muted-foreground',
            'data-testid': 'usn-path-as-of-mft',
          },
          PATH_AS_OF_MFT_LABEL
        ),
      React.createElement(
        'div',
        { className: 'text-sm text-gray-600' },
        React.createElement(
          'span',
          {
            className:
              'bg-purple-100 text-purple-800 px-2 py-0.5 rounded-full text-xs',
          },
          reason
        )
      )
    );
  },
};
