import React from 'react';
import { Globe } from 'lucide-react';
import { DetailFormatter, getUnmappedFields, type ArtifactSource } from './types';

function httpUrl(source: ArtifactSource): string {
  const http = source.http_request as { url?: { url?: string } } | undefined;
  return String(http?.url?.url || '');
}

export function browserActivitySummary(source: ArtifactSource): string {
  const unmapped = getUnmappedFields(source);
  const kind = String(unmapped.record_kind || '');
  const product = String(unmapped.browser_product || '');
  const prefix = product ? `${product}: ` : '';
  if (kind === 'download') {
    const file = source.file as { name?: string; path?: string } | undefined;
    const name = String(file?.name || file?.path || 'download');
    const state = String(unmapped.download_state || '');
    return `${prefix}Download ${name}${state ? ` (${state})` : ''}`;
  }
  if (kind === 'typed_search') {
    const query = String(unmapped.query || '');
    return `${prefix}Search ${query || '(empty query)'}`;
  }
  if (kind === 'cookie') {
    const host = String(unmapped.cookie_host || httpUrl(source) || 'cookie');
    const name = String(unmapped.cookie_name || '');
    return `${prefix}Cookie ${name}${name ? ' ' : ''}@ ${host}`;
  }
  if (kind === 'saved_login') {
    const user = String(unmapped.username || '');
    const origin = httpUrl(source) || 'login';
    return `${prefix}Saved login ${user ? `${user} @ ` : ''}${origin}`;
  }
  if (kind === 'session_tab') {
    return `${prefix}Session tab ${httpUrl(source) || 'unknown URL'}`;
  }
  if (kind === 'media_playback') {
    return `${prefix}Media ${httpUrl(source) || 'unknown URL'}`;
  }
  const url = httpUrl(source) || String(unmapped.url || 'unknown URL');
  const visitType = String(unmapped.visit_type || '');
  return `${prefix}Visit ${url}${visitType ? ` (${visitType})` : ''}`;
}

export const browserActivityFormatter: DetailFormatter = {
  icon: React.createElement(Globe, { className: 'h-4 w-4 text-sky-500' }),
  formatSummary: browserActivitySummary,
  format: (source) => {
    const summary = browserActivitySummary(source);
    const unmapped = getUnmappedFields(source);
    const profile = String(unmapped.browser_profile || '');
    return React.createElement(
      'div',
      { className: 'flex flex-col gap-1' },
      React.createElement(
        'div',
        { className: 'flex items-center gap-2' },
        React.createElement(Globe, { className: 'h-4 w-4 text-sky-500' }),
        React.createElement('span', { className: 'font-medium break-all' }, summary)
      ),
      profile
        ? React.createElement(
            'span',
            { className: 'text-xs text-gray-600 font-mono' },
            profile
          )
        : null
    );
  },
};
