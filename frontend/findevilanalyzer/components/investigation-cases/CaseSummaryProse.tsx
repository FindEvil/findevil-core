"use client";

import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import {
  findCaseSummaryEntitySpans,
  type CaseSummaryEntity,
} from "@/lib/case-summary-entities";
import {
  CaseEntityBadge,
  VirusTotalBadge,
} from "@/components/investigation-cases/CaseEntityBadge";

type CaseSummaryProseProps = {
  text: string;
  className?: string;
  entities?: CaseSummaryEntity[];
  onEntityOpen?: (entity: CaseSummaryEntity) => void;
};

function renderSegment(
  text: string,
  keyPrefix: string,
  entities: CaseSummaryEntity[],
  onEntityOpen?: (entity: CaseSummaryEntity) => void
): ReactNode[] {
  const spans = findCaseSummaryEntitySpans(text, entities);
  if (spans.length === 0) {
    return [text];
  }

  const nodes: ReactNode[] = [];
  let last = 0;
  spans.forEach((span, i) => {
    if (span.start > last) {
      nodes.push(text.slice(last, span.start));
    }
    const { hit } = span;
    if (hit.kind === "virustotal") {
      nodes.push(
        <VirusTotalBadge
          key={`${keyPrefix}-vt-${i}`}
          sha256={hit.sha256}
          label={hit.isMarker ? undefined : "VirusTotal report"}
        />
      );
    } else {
      nodes.push(
        <CaseEntityBadge
          key={`${keyPrefix}-ent-${i}`}
          entity={hit.entity}
          displayText={hit.kind === "match" ? hit.raw : hit.entity.label}
          onOpen={onEntityOpen}
        />
      );
    }
    last = span.end;
  });
  if (last < text.length) {
    nodes.push(text.slice(last));
  }
  return nodes;
}

/**
 * Renders case MDR summary prose with VirusTotal links and entity badges
 * (hosts, identities, accounts) that open existing sidebars on click.
 */
export function CaseSummaryProse({
  text,
  className,
  entities = [],
  onEntityOpen,
}: CaseSummaryProseProps) {
  const paragraphs = (text || "").split(/\n\s*\n/);
  return (
    <div className={cn("flex flex-col gap-3 text-sm text-foreground/90", className)}>
      {paragraphs.map((para, idx) => (
        <div key={idx} className="whitespace-pre-wrap">
          {renderSegment(para, `p${idx}`, entities, onEntityOpen)}
        </div>
      ))}
    </div>
  );
}
