import React from 'react';
import { LayoutList } from 'lucide-react';
import { DetailFormatter, getUnmappedFields, type ArtifactSource } from './types';

const KIND_LABEL: Record<string, string> = {
  app_engagement: 'App engagement',
  content_opened: 'Content opened',
  clipboard: 'Clipboard',
  other: 'Other',
};

export function activitiesCacheSummary(source: ArtifactSource): string {
  const unmapped = getUnmappedFields(source);
  const kind = String(unmapped.record_kind || 'other');
  const label = KIND_LABEL[kind] || 'Activities cache';
  const synced = unmapped.on_host === false ? ' (synced)' : '';
  if (kind === 'content_opened') {
    const file = source.file as { name?: string; path?: string } | undefined;
    const name = String(file?.name || file?.path || unmapped.content_uri || 'file');
    return `${label}${synced} ${name}`;
  }
  if (kind === 'clipboard') {
    const text = String(unmapped.clipboard_text || '').trim();
    const clipped = text.length > 80 ? `${text.slice(0, 80)}…` : text;
    return `${label}${synced}${clipped ? ` ${clipped}` : ''}`;
  }
  const process = source.process as { name?: string } | undefined;
  const app =
    String(process?.name || unmapped.app_display_name || unmapped.display_text || 'app');
  return `${label}${synced} ${app}`;
}

export const activitiesCacheFormatter: DetailFormatter = {
  icon: React.createElement(LayoutList, { className: 'h-4 w-4 text-violet-500' }),
  formatSummary: activitiesCacheSummary,
  format: (source) => {
    const summary = activitiesCacheSummary(source);
    const unmapped = getUnmappedFields(source);
    const sourceTable = String(unmapped.source_table || '');
    return React.createElement(
      'div',
      { className: 'flex flex-col gap-1' },
      React.createElement(
        'div',
        { className: 'flex items-center gap-2' },
        React.createElement(LayoutList, { className: 'h-4 w-4 text-violet-500' }),
        React.createElement('span', { className: 'font-medium break-all' }, summary)
      ),
      sourceTable
        ? React.createElement(
            'span',
            { className: 'text-xs text-gray-600 font-mono' },
            sourceTable
          )
        : null
    );
  },
};
