import React from 'react';
import { Link2 } from 'lucide-react';
import { DetailFormatter, getUnmappedFields } from './types';

/**
 * Evidence paths (FileVault / zip / object keys) often percent-encode segments
 * (`%28` → `(`). Decode for display; leave the string alone if decoding fails.
 */
export function decodePercentEncodedPath(path: string): string {
  if (!path || !/%[0-9A-Fa-f]{2}/.test(path)) return path;
  return path
    .split(/([/\\])/)
    .map((part) => {
      if (part === '/' || part === '\\' || !/%[0-9A-Fa-f]{2}/.test(part)) {
        return part;
      }
      try {
        return decodeURIComponent(part);
      } catch {
        return part;
      }
    })
    .join('');
}

/** Basename of the .lnk itself from unmapped.source_path (not the target). */
export function lnkShortcutBasename(sourcePath: unknown): string {
  if (sourcePath == null || String(sourcePath).trim() === '') return '';
  const decoded = decodePercentEncodedPath(String(sourcePath));
  const base = decoded.replace(/\\/g, '/').split('/').pop() || '';
  return base.replace(/\.dontrun$/i, '') || base;
}

export const lnkFormatter: DetailFormatter = {
  icon: React.createElement(Link2, { className: 'h-4 w-4 text-sky-500' }),
  format: (source) => {
    const file = source.file || {};
    const unmapped = getUnmappedFields(source);
    const lnkName =
      lnkShortcutBasename(unmapped.source_path) ||
      String(file.name || 'shortcut.lnk');
    const targetPath = String(file.path || '');
    const recovered = Boolean(unmapped.recovered_from_mft_resident);
    const deletedRaw = unmapped.is_deleted ?? unmapped.IsDeleted;
    const deleted =
      deletedRaw === true || String(deletedRaw ?? '').toLowerCase() === 'true';

    return React.createElement(
      'div',
      { className: 'flex flex-col gap-1' },
      React.createElement(
        'div',
        { className: 'flex flex-wrap items-center gap-2' },
        React.createElement(Link2, { className: 'h-4 w-4 shrink-0 text-sky-500' }),
        React.createElement('span', { className: 'font-medium break-all' }, lnkName),
        recovered
          ? React.createElement(
              'span',
              {
                className:
                  'bg-amber-100 text-amber-900 px-2 py-0.5 rounded-full text-xs',
              },
              'Recovered'
            )
          : null,
        deleted
          ? React.createElement(
              'span',
              {
                className: 'bg-red-100 text-red-800 px-2 py-0.5 rounded-full text-xs',
              },
              'Deleted MFT'
            )
          : null
      ),
      targetPath
        ? React.createElement(
            'div',
            { className: 'text-sm text-gray-600 font-mono break-all' },
            targetPath
          )
        : null
    );
  },
};
