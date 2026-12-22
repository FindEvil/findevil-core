import Link from 'next/link';
import { Badge } from '@/components/ui/badge';
import type { DetectionContributingSignal } from '@/lib/detection-api';
import {
  formatSignalEntities,
  severityBadgeVariant,
} from '@/lib/detection-findings-ui';
import { orgSearchDocumentHref } from '@/lib/org-search-href';
import { shortCitationId } from '@/forensics-ai/lib/investigation-assistant-citations';

function formatTimestamp(ts: string | number | undefined): string {
  if (ts === undefined || ts === null || ts === '') return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function ContributingSignalsList({
  orgId,
  signals,
}: {
  orgId: string;
  signals: DetectionContributingSignal[];
}) {
  if (!signals.length) {
    return (
      <p className="text-sm text-muted-foreground">
        No contributing signals were loaded for this correlated finding.
      </p>
    );
  }

  return (
    <ul className="flex flex-col gap-3" data-testid="contributing-signals-list">
      {signals.map((signal) => {
        const searchHref = orgSearchDocumentHref(orgId, {
          docId: signal.source_doc_id,
          index: signal.source_index || undefined,
        });
        const level = signal.rule_level || 'medium';
        return (
          <li
            key={signal.id}
            className="rounded-md border border-border bg-muted/30 p-3 flex flex-col gap-2"
          >
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium text-foreground line-clamp-2">
                  {signal.rule_title || signal.rule_id || 'Signal'}
                </p>
                {signal.rule_id ? (
                  <p className="text-xs font-mono text-muted-foreground mt-0.5">
                    rule={signal.rule_id}
                  </p>
                ) : null}
              </div>
              <Badge variant={severityBadgeVariant(level)} className="capitalize shrink-0">
                {level}
              </Badge>
            </div>
            <dl className="grid grid-cols-1 gap-1 text-xs text-muted-foreground sm:grid-cols-2">
              <div>
                <dt className="inline font-medium text-foreground/80">Time: </dt>
                <dd className="inline font-mono">{formatTimestamp(signal.time)}</dd>
              </div>
              <div>
                <dt className="inline font-medium text-foreground/80">Artifact: </dt>
                <dd className="inline font-mono">{signal.source_index || '—'}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="inline font-medium text-foreground/80">Entity: </dt>
                <dd className="inline">{formatSignalEntities(signal.entities)}</dd>
              </div>
            </dl>
            {searchHref ? (
              <Link
                href={searchHref}
                className="text-xs text-primary underline-offset-4 hover:underline font-mono w-fit"
              >
                Open source record ({signal.source_index || 'document'}/
                {shortCitationId(signal.source_doc_id)})
              </Link>
            ) : (
              <p className="text-xs font-mono text-muted-foreground">No source record link</p>
            )}
          </li>
        );
      })}
    </ul>
  );
}