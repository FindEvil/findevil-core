'use client';

import * as React from 'react';
import Link from 'next/link';
import { ExternalLink, Loader2 } from 'lucide-react';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import { ResizableSheetBody } from '@/components/ResizableSheetBody';
import { useResizableSidebarWidth } from '@/hooks/use-resizable-sidebar-width';
import {
  fetchSessionEvents,
  compactSystemLabel,
  formatTimestamp,
  evtxEventSummary,
  parseDomainUser,
  type SessionEventHit,
} from '@/lib/identity';
import { getEvtxEventId } from '@/lib/evtx-normalize';
export type SessionTimelineTarget = {
  systemName: string;
  logonId: string;
  systemDisplayName?: string | null;
  /** Prefer display name from Identity page; Search may pass actor name. */
  identityDisplayName?: string | null;
  identitySid?: string | null;
  identityDomain?: string | null;
};

function hitTimestampMs(hit: SessionEventHit): number | null {
  const ts = hit['@timestamp'];
  if (ts == null) return null;
  if (typeof ts === 'number') {
    return ts > 1e12 ? ts : ts * 1000;
  }
  const parsed = Date.parse(String(ts));
  return Number.isNaN(parsed) ? null : parsed;
}

function hitTimestampIso(hit: SessionEventHit): string | null {
  const ms = hitTimestampMs(hit);
  if (ms == null) return null;
  return new Date(ms).toISOString();
}

/** Same deep-link shape as backend `build_session_search_path`. */
export function buildSessionSearchPath(
  orgId: number | string,
  systemName: string,
  logonId: string
): string {
  const df = JSON.stringify([{ f: 'system_name', op: 'eq', v: systemName }]);
  const qs = new URLSearchParams({
    index: 'evtx',
    q: logonId,
    df,
  });
  return `/organization/${orgId}/search?${qs.toString()}`;
}

const LOGON_TYPE_LABELS: Record<number, string> = {
  2: 'Interactive',
  3: 'Network',
  4: 'Batch',
  5: 'Service',
  7: 'Unlock',
  8: 'Network cleartext',
  9: 'New credentials',
  10: 'Remote interactive (RDP)',
  11: 'Cached interactive',
};

function formatDuration(earliestMs: number, latestMs: number): string {
  const ms = Math.max(0, latestMs - earliestMs);
  if (ms < 1000) return '< 1s';
  const totalSec = Math.floor(ms / 1000);
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const minutes = Math.floor((totalSec % 3600) / 60);
  const seconds = totalSec % 60;
  const parts: string[] = [];
  if (days) parts.push(`${days}d`);
  if (hours) parts.push(`${hours}h`);
  if (minutes) parts.push(`${minutes}m`);
  if (seconds && parts.length < 2) parts.push(`${seconds}s`);
  if (!parts.length) parts.push(`${seconds}s`);
  return parts.join(' ');
}

function inferSessionType(events: SessionEventHit[]): string | null {
  let sawRdp = false;
  let logonType: number | null = null;
  for (const ev of events) {
    if (ev.class_uid === 4005) sawRdp = true;
    const unmapped = ev.unmapped || {};
    if (unmapped.is_rdp === true) sawRdp = true;
    const lt =
      (typeof ev.logon_type_id === 'number' ? ev.logon_type_id : null) ??
      (typeof unmapped.logon_type === 'number'
        ? (unmapped.logon_type as number)
        : null);
    if (lt != null && logonType == null) logonType = lt;
  }
  if (sawRdp || logonType === 10) return 'Remote interactive (RDP)';
  if (logonType != null && LOGON_TYPE_LABELS[logonType]) {
    return LOGON_TYPE_LABELS[logonType];
  }
  return null;
}

function identityFromEvents(events: SessionEventHit[]): {
  name: string | null;
  sid: string | null;
  domain: string | null;
} {
  for (const ev of events) {
    const user = ev.actor?.user;
    let name =
      typeof user?.name === 'string' && user.name.trim() ? user.name.trim() : null;
    let domain =
      typeof user?.domain === 'string' && user.domain.trim()
        ? user.domain.trim()
        : null;
    const sid =
      typeof user?.uid === 'string' && user.uid.trim() ? user.uid.trim() : null;
    if (name && name.includes('\\')) {
      const parsed = parseDomainUser(name);
      if (!domain && parsed.domain) domain = parsed.domain;
      name = parsed.displayName;
    }
    if (name || sid || domain) return { name, sid, domain };
  }
  return { name: null, sid: null, domain: null };
}

function SummaryField({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <div className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
        {label}
      </div>
      <div className="text-foreground mt-0.5 text-sm break-words">{children}</div>
    </div>
  );
}

export function SessionTimelinePanel({
  orgId,
  target,
  open,
  onOpenChange,
}: {
  orgId: number | string;
  target: SessionTimelineTarget | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [events, setEvents] = React.useState<SessionEventHit[]>([]);
  const [totalEvents, setTotalEvents] = React.useState<number>(0);
  const [serverBounds, setServerBounds] = React.useState<{
    earliest: string | null;
    latest: string | null;
  }>({ earliest: null, latest: null });
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const {
    width: panelWidth,
    setWidth: setPanelWidth,
    dragging: panelDragging,
    setDragging: setPanelDragging,
  } = useResizableSidebarWidth('fe.session-sidebar.width', 768);

  React.useEffect(() => {
    if (!open || !target?.systemName || !target?.logonId || !orgId) {
      return;
    }
    let cancelled = false;
    (async () => {
      setLoading(true);
      setError(null);
      setEvents([]);
      setTotalEvents(0);
      setServerBounds({ earliest: null, latest: null });
      try {
        const data = await fetchSessionEvents(orgId, {
          system_name: target.systemName,
          logon_id: target.logonId,
        });
        if (!cancelled) {
          const list = data.results || [];
          setEvents(list);
          setTotalEvents(
            typeof data.total === 'number' && data.total >= list.length
              ? data.total
              : list.length
          );
          setServerBounds({
            earliest: data.earliest ?? null,
            latest: data.latest ?? null,
          });
        }
      } catch (e) {
        if (!cancelled) {
          setError(e instanceof Error ? e.message : 'Failed to load session');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [open, orgId, target?.systemName, target?.logonId]);

  const hostLabel =
    target?.systemDisplayName?.trim() || target?.systemName || '—';

  const summary = React.useMemo(() => {
    let minMs: number | null = null;
    let maxMs: number | null = null;
    for (const ev of events) {
      const ms = hitTimestampMs(ev);
      if (ms == null) continue;
      if (minMs == null || ms < minMs) minMs = ms;
      if (maxMs == null || ms > maxMs) maxMs = ms;
    }
    const fromEvents = identityFromEvents(events);
    let identityName =
      target?.identityDisplayName?.trim() || fromEvents.name || null;
    let identityDomain =
      target?.identityDomain?.trim() || fromEvents.domain || null;
    const identitySid = target?.identitySid?.trim() || fromEvents.sid || null;
    if (identityName && identityName.includes('\\')) {
      const parsed = parseDomainUser(identityName);
      if (!identityDomain && parsed.domain) identityDomain = parsed.domain;
      identityName = parsed.displayName;
    }
    const parsedServerEarliest = serverBounds.earliest
      ? Date.parse(serverBounds.earliest)
      : NaN;
    const parsedServerLatest = serverBounds.latest
      ? Date.parse(serverBounds.latest)
      : NaN;
    const effectiveMinMs = Number.isFinite(parsedServerEarliest)
      ? parsedServerEarliest
      : minMs;
    const effectiveMaxMs = Number.isFinite(parsedServerLatest)
      ? parsedServerLatest
      : maxMs;
    return {
      earliestIso:
        serverBounds.earliest ||
        (effectiveMinMs != null ? new Date(effectiveMinMs).toISOString() : null),
      latestIso:
        serverBounds.latest ||
        (effectiveMaxMs != null ? new Date(effectiveMaxMs).toISOString() : null),
      duration:
        effectiveMinMs != null && effectiveMaxMs != null
          ? formatDuration(effectiveMinMs, effectiveMaxMs)
          : null,
      sessionType: inferSessionType(events),
      identityName,
      identitySid,
      identityDomain,
    };
  }, [
    events,
    serverBounds.earliest,
    serverBounds.latest,
    target?.identityDisplayName,
    target?.identitySid,
    target?.identityDomain,
  ]);

  const searchHref =
    target?.systemName && target?.logonId
      ? buildSessionSearchPath(orgId, target.systemName, target.logonId)
      : null;

  return (
    <Sheet open={open} onOpenChange={onOpenChange} modal={false}>
      <SheetContent
        side="right"
        showOverlay={false}
        showCloseButton={false}
        style={{ width: panelWidth, maxWidth: '80vw' }}
        className="w-full bg-card border-border text-foreground flex flex-col p-0 gap-0 sm:max-w-none"
      >
        <ResizableSheetBody
          width={panelWidth}
          dragging={panelDragging}
          onWidthChange={setPanelWidth}
          onDraggingChange={setPanelDragging}
          resizeLabel="Resize session panel"
          closeLabel="Close session panel"
        >
        <SheetHeader className="p-5 pb-4 border-b border-border text-left shrink-0 space-y-3">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <SheetTitle className="text-foreground text-xl">Session</SheetTitle>
              <SheetDescription className="text-muted-foreground text-sm space-y-1">
                <span className="block font-mono text-foreground text-sm">
                  {target?.logonId || '—'}
                </span>
                <span className="block">
                  {compactSystemLabel(hostLabel)}
                  {!loading && !error ? (
                    <span className="text-muted-foreground">
                      {' '}
                      ·{' '}
                      {totalEvents > events.length
                        ? `showing first ${events.length} of ${totalEvents.toLocaleString()} actions`
                        : `${events.length} action${events.length === 1 ? '' : 's'}`}
                    </span>
                  ) : null}
                </span>
              </SheetDescription>
            </div>
            {searchHref ? (
              <Button
                asChild
                size="sm"
                variant="outline"
                className="h-6 shrink-0 px-2 text-[11px] gap-1"
              >
                <Link href={searchHref} target="_blank" rel="noopener noreferrer">
                  <ExternalLink className="size-3" />
                  Query
                </Link>
              </Button>
            ) : null}
          </div>
          {!loading && !error ? (
            <div className="space-y-2">
              <div className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                Summary
              </div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                <SummaryField label="Identity">
                  {summary.identityName || '—'}
                </SummaryField>
                <SummaryField label="Domain">
                  {summary.identityDomain || '—'}
                </SummaryField>
                <SummaryField label="SID">
                  {summary.identitySid ? (
                    <span className="font-mono text-xs break-all">
                      {summary.identitySid}
                    </span>
                  ) : (
                    '—'
                  )}
                </SummaryField>
                <SummaryField label="Session type">
                  {summary.sessionType || 'Unknown'}
                </SummaryField>
                <SummaryField label="Duration">
                  {summary.duration || '—'}
                </SummaryField>
                <SummaryField label="Earliest">
                  {formatTimestamp(summary.earliestIso)}
                </SummaryField>
                <SummaryField label="Latest">
                  {formatTimestamp(summary.latestIso)}
                </SummaryField>
              </div>
            </div>
          ) : null}
        </SheetHeader>

        <div className="flex-1 min-h-0 flex flex-col">
          {loading ? (
            <div className="flex items-center justify-center gap-2 py-16 text-muted-foreground text-sm">
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading session actions…
            </div>
          ) : error ? (
            <p className="p-6 text-sm text-destructive">{error}</p>
          ) : events.length === 0 ? (
            <p className="p-6 text-sm text-muted-foreground">
              No EVTX actions found for this LogonId on this host.
            </p>
          ) : (
            <ScrollArea className="flex-1 min-h-0">
              <div className="px-4 py-3">
                <table className="w-full table-fixed border-collapse">
                  <colgroup>
                    <col className="w-[9.75rem]" />
                    <col className="w-[4.5rem]" />
                    <col />
                    <col className="w-[8.5rem]" />
                  </colgroup>
                  <thead>
                    <tr className="border-b border-border text-left">
                      <th className="pb-2 pr-3 text-xs font-medium text-muted-foreground">
                        Time
                      </th>
                      <th className="pb-2 pr-3 text-xs font-medium text-muted-foreground">
                        Event ID
                      </th>
                      <th className="pb-2 pr-3 text-xs font-medium text-muted-foreground">
                        Action
                      </th>
                      <th className="pb-2 text-xs font-medium text-muted-foreground">
                        System
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {events.map((ev, i) => {
                      const tsStr = hitTimestampIso(ev);
                      const eventId = getEvtxEventId(
                        ev as Record<string, unknown>
                      );
                      const action = evtxEventSummary(
                        ev as Record<string, unknown>
                      );
                      const sys =
                        (ev.system_name as string | undefined) ||
                        target?.systemName ||
                        '—';
                      const sysLabel = compactSystemLabel(
                        sys === target?.systemName ? hostLabel : sys
                      );
                      return (
                        <tr
                          key={`${tsStr}-${eventId ?? 'x'}-${i}`}
                          className="border-b border-border/40 align-top"
                        >
                          <td className="py-1.5 pr-3 text-sm text-muted-foreground whitespace-nowrap">
                            {formatTimestamp(tsStr)}
                          </td>
                          <td className="py-1.5 pr-3 text-sm font-mono text-muted-foreground whitespace-nowrap tabular-nums">
                            {eventId ?? '—'}
                          </td>
                          <td className="py-1.5 pr-3 text-sm text-foreground break-words">
                            {action}
                          </td>
                          <td
                            className="py-1.5 text-sm text-muted-foreground truncate"
                            title={sysLabel}
                          >
                            {sysLabel}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </ScrollArea>
          )}
        </div>
        </ResizableSheetBody>
      </SheetContent>
    </Sheet>
  );
}
