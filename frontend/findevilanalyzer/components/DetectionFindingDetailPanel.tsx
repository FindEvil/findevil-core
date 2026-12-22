'use client';

import * as React from 'react';
import Link from 'next/link';
import { Loader2, Search } from 'lucide-react';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { HighlightedText } from '@/components/HighlightedText';
import { AskAssistantButton } from '@/forensics-ai/components/investigation-assistant/AskAssistantButton';
import { SentinelOneThreatFileFetchDialog } from '@/components/SentinelOneThreatFileFetchDialog';
import {
  fetchSourceEvent,
  getDetectionFinding,
  type DetectionFindingDetail,
} from '@/lib/detection-api';
import { fetchCurrentUserShared } from '@/lib/shared-api-cache';
import { orgSearchDocumentHref } from '@/lib/org-search-href';
import { shortCitationId } from '@/forensics-ai/lib/investigation-assistant-citations';
import {
  extractEvidenceTexts,
  extractSigmaMatchNeedles,
  findHighlightSpans,
} from '@/lib/sigma-match-highlight';
import { CorrelatedFindingBadge } from '@/components/detection/CorrelatedFindingBadge';
import { ContributingSignalsList } from '@/components/detection/ContributingSignalsList';
import { isCorrelatedFinding } from '@/lib/detection-findings-ui';

function formatTimestamp(ts: string | number | undefined): string {
  if (ts === undefined || ts === null || ts === '') return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function DetectionFindingDetailPanel({
  orgId,
  findingId,
  open,
  onOpenChange,
}: {
  orgId: string;
  findingId: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [finding, setFinding] = React.useState<DetectionFindingDetail | null>(null);
  const [source, setSource] = React.useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [sourceError, setSourceError] = React.useState<string | null>(null);
  const [isStaff, setIsStaff] = React.useState(false);
  const [fetchOpen, setFetchOpen] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    let cancelled = false;
    (async () => {
      try {
        const me = await fetchCurrentUserShared<{ is_staff?: boolean }>();
        if (!me) return;
        if (!cancelled) setIsStaff(Boolean(me.is_staff));
      } catch {
        if (!cancelled) setIsStaff(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [open]);

  React.useEffect(() => {
    if (!open || !findingId || !orgId) return;
    let cancelled = false;
    (async () => {
      setLoading(true);
      setError(null);
      setSourceError(null);
      setFinding(null);
      setSource(null);
      setFetchOpen(false);
      try {
        const { finding: detail } = await getDetectionFinding(orgId, findingId);
        if (cancelled) return;
        setFinding(detail);
        if (detail.source?.doc_id) {
          try {
            const hit = await fetchSourceEvent(
              detail.source.index || '',
              detail.source.doc_id
            );
            if (!cancelled) setSource(hit?._source ?? null);
          } catch (e) {
            if (!cancelled) {
              setSourceError(
                e instanceof Error ? e.message : 'Failed to load source event'
              );
            }
          }
        }
      } catch (e) {
        if (!cancelled) {
          setError(e instanceof Error ? e.message : 'Failed to load finding');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [open, findingId, orgId]);

  const needles = React.useMemo(
    () => extractSigmaMatchNeedles(finding?.rule?.content || ''),
    [finding?.rule?.content]
  );

  const evidenceBlocks = React.useMemo(() => {
    const fromSource = extractEvidenceTexts(source);
    if (fromSource.length > 0) return fromSource;
    if (finding?.details) return [{ label: 'Details', text: finding.details }];
    return [];
  }, [source, finding?.details]);

  const searchHref = React.useMemo(() => {
    const docId = finding?.source?.doc_id;
    if (!docId) return null;
    return orgSearchDocumentHref(orgId, {
      docId,
      index: finding.source?.index,
    });
  }, [finding?.source?.doc_id, finding?.source?.index, orgId]);

  const canFetchThreatFile = React.useMemo(() => {
    if (!isStaff || !finding) return false;
    if (finding.engine !== 'sentinelone') return false;
    const kind = (finding.item_kind || finding.channel || '').toLowerCase();
    if (kind !== 'threat') return false;
    const threatId = (finding.vendor_id || finding.record_id || '').trim();
    if (!threatId) return false;
    if (!finding.system_id) return false;
    return true;
  }, [finding, isStaff]);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full sm:max-w-xl md:max-w-2xl flex flex-col p-0 gap-0">
        <SheetHeader className="flex flex-col gap-2 px-6 pt-6 pb-4 border-b border-border shrink-0">
          <div className="flex items-start justify-between gap-2 pr-6">
            <SheetTitle className="text-left">
              {finding?.rule_title || 'Detection finding'}
            </SheetTitle>
            <div className="flex shrink-0 items-center gap-2">
              {canFetchThreatFile ? (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setFetchOpen(true)}
                >
                  Fetch threat file
                </Button>
              ) : null}
              {searchHref ? (
                <Button variant="outline" size="sm" asChild>
                  <Link href={searchHref}>
                    <Search data-icon="inline-start" />
                    View in Search
                  </Link>
                </Button>
              ) : null}
              {findingId ? (
                <AskAssistantButton
                  selection={{
                    module: 'detections',
                    findingIds: [findingId],
                    attachments: [
                      {
                        kind: 'finding',
                        id: findingId,
                        label:
                          finding?.rule_title ||
                          `Finding ${findingId.slice(0, 8)}…`,
                        subtitle: [
                          finding?.level,
                          finding?.system_name,
                          finding?.event_id ? `Event ${finding.event_id}` : null,
                        ]
                          .filter(Boolean)
                          .join(' · ') || 'Detection finding',
                      },
                    ],
                  }}
                />
              ) : null}
            </div>
          </div>
          {finding ? (
            <div className="flex flex-wrap gap-2">
              <CorrelatedFindingBadge finding={finding} />
              <Badge variant="outline">{finding.level}</Badge>
              {finding.channel ? <Badge variant="secondary">{finding.channel}</Badge> : null}
              {finding.system_name ? (
                <Badge variant="outline">{finding.system_name}</Badge>
              ) : null}
              {finding.event_id ? (
                <Badge variant="outline">Event {finding.event_id}</Badge>
              ) : null}
            </div>
          ) : null}
          <SheetDescription className="text-left text-xs font-mono">
            {[
              finding?.time ? formatTimestamp(finding.time) : null,
              finding?.rule_id ? `rule=${finding.rule_id}` : null,
              finding?.computer || null,
            ]
              .filter(Boolean)
              .join(' · ') || 'Detection finding details'}
          </SheetDescription>
        </SheetHeader>

        <ScrollArea className="flex-1 px-6 py-4">
          {loading ? (
            <div className="flex justify-center py-12">
              <Loader2 className="h-8 w-8 animate-spin text-primary" />
            </div>
          ) : error ? (
            <p className="text-sm text-destructive">{error}</p>
          ) : finding ? (
            <div className="flex flex-col gap-6">
              {isCorrelatedFinding(finding) ? (
                <section className="flex flex-col gap-2">
                  <h3 className="text-sm font-semibold text-foreground">
                    Contributing signals
                  </h3>
                  <p className="text-xs text-muted-foreground">
                    Each row is a signal-tier rule hit that rolled up into this correlated finding.
                  </p>
                  <ContributingSignalsList
                    orgId={orgId}
                    signals={finding.contributing_signals ?? []}
                  />
                  <Separator />
                </section>
              ) : null}

              <section className="flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-foreground">Matched log</h3>
                  {searchHref ? (
                    <Button variant="link" size="sm" className="h-auto px-0" asChild>
                      <Link href={searchHref}>Open source event</Link>
                    </Button>
                  ) : null}
                </div>
                <p className="text-xs text-muted-foreground">
                  Highlights show literal Sigma contains / startswith / endswith / equals
                  matches. Regex, wildcards, and field references are not highlighted.
                </p>
                {sourceError && (
                  <p className="text-xs text-destructive">{sourceError}</p>
                )}
                {evidenceBlocks.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    {searchHref
                      ? 'No preview text in this panel. Open the source event in Search to view the full document.'
                      : 'No evidence text available.'}
                  </p>
                ) : (
                  evidenceBlocks.map((block) => {
                    const spans = findHighlightSpans(block.text, needles);
                    return (
                      <div key={block.label} className="flex flex-col gap-1">
                        <p className="text-xs font-medium text-muted-foreground">{block.label}</p>
                        <pre className="text-xs font-mono bg-muted/50 border border-border rounded-md p-3 max-h-64 overflow-auto">
                          <HighlightedText text={block.text} spans={spans} />
                        </pre>
                      </div>
                    );
                  })
                )}
              </section>

              <Separator />

              <section className="flex flex-col gap-2">
                <h3 className="text-sm font-semibold text-foreground">Detection rule</h3>
                {finding.rule?.content ? (
                  <pre className="text-xs font-mono bg-muted/50 border border-border rounded-md p-3 max-h-80 overflow-auto whitespace-pre-wrap break-all">
                    {finding.rule.content}
                  </pre>
                ) : (
                  <p className="text-sm text-muted-foreground">
                    Rule not found in the detection catalog
                    {finding.rule_id ? ` (id ${finding.rule_id})` : ''}.
                  </p>
                )}
              </section>

              <Separator />

              <section className="flex flex-col gap-1 text-xs text-muted-foreground font-mono">
                {searchHref ? (
                  <p>
                    source:{' '}
                    <Link
                      href={searchHref}
                      className="text-primary underline-offset-4 hover:underline"
                    >
                      {finding.source?.index || 'document'}/
                      {shortCitationId(finding.source?.doc_id)}
                    </Link>
                  </p>
                ) : (
                  <p>
                    source: {finding.source?.index}/{finding.source?.doc_id || '—'}
                  </p>
                )}
                {finding.source?.original_event_uid ? (
                  <p>original_event_uid: {finding.source.original_event_uid}</p>
                ) : null}
              </section>
            </div>
          ) : null}
        </ScrollArea>
      </SheetContent>
      {canFetchThreatFile && finding?.system_id ? (
        <SentinelOneThreatFileFetchDialog
          open={fetchOpen}
          onOpenChange={setFetchOpen}
          orgId={orgId}
          systemId={finding.system_id}
          threatId={(finding.vendor_id || finding.record_id || '').trim()}
          filePath={finding.file_path}
          hostName={finding.system_name || finding.computer}
        />
      ) : null}
    </Sheet>
  );
}
