import React from 'react';
import { Server } from 'lucide-react';
import { DetailFormatter, type ArtifactSource } from './types';

function httpBlock(source: ArtifactSource) {
  return (source.http_request as {
    http_method?: string;
    url?: { path?: string; query_string?: string };
  }) || {};
}

function responseBlock(source: ArtifactSource) {
  return (source.http_response as { code?: number }) || {};
}

function srcIp(source: ArtifactSource): string {
  const ep = source.src_endpoint as { ip?: string } | undefined;
  return String(ep?.ip || '').trim();
}

function actorUser(source: ArtifactSource): string {
  const actor = source.actor as { user?: { name?: string } } | undefined;
  return String(actor?.user?.name || '').trim();
}

function substatus(source: ArtifactSource): string {
  const iis = (source.unmapped as { iis?: { sc_substatus?: number | string } } | undefined)?.iis;
  const raw = iis?.sc_substatus;
  if (raw == null || raw === '' || raw === 0 || raw === '0') {
    return '';
  }
  return String(raw);
}

/** Summary line per spec v2 §5.8 / #627 search display. */
export function iisSummary(source: ArtifactSource): string {
  const req = httpBlock(source);
  const res = responseBlock(source);
  const method = String(req.http_method || 'GET').trim() || 'GET';
  const path = String(req.url?.path || '/').trim() || '/';
  const query = String(req.url?.query_string || '').trim();
  const status = res.code != null ? String(res.code) : '?';
  const sub = substatus(source);
  const statusPart = sub ? `${status}.${sub}` : status;
  const ip = srcIp(source);
  const user = actorUser(source);
  const pathPart = query ? `${path}?${query}` : path;
  const fromPart = ip ? ` from ${ip}` : '';
  const userPart = user && user !== '-' ? ` (${user})` : '';
  return `${method} ${pathPart} → ${statusPart}${fromPart}${userPart}`;
}

export const iisFormatter: DetailFormatter = {
  icon: React.createElement(Server, { className: 'h-4 w-4 text-indigo-500' }),
  formatSummary: iisSummary,
  format: (source) => {
    const summary = iisSummary(source);
    return React.createElement(
      'div',
      { className: 'flex flex-col gap-1' },
      React.createElement(
        'div',
        { className: 'flex items-center gap-2' },
        React.createElement(Server, { className: 'h-4 w-4 text-indigo-500' }),
        React.createElement('span', { className: 'font-medium break-all font-mono text-sm' }, summary)
      )
    );
  },
};