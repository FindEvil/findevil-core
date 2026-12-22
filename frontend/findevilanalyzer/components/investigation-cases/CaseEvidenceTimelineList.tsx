"use client";

import { Separator } from "@/components/ui/separator";
import {
  buildCaseEvidenceTimelineItems,
  formatEvidenceGapDuration,
} from "@/lib/case-evidence-timeline";
import type { Citation } from "@/forensics-ai/lib/investigation-assistant-api";
import { EvidenceCitationCard } from "./CaseEvidenceCards";

export function CaseEvidenceTimelineList({
  orgId,
  citations,
  caseId,
  caseTitle,
}: {
  orgId: string;
  citations: Citation[];
  caseId: string;
  caseTitle: string;
}) {
  const items = buildCaseEvidenceTimelineItems(citations || []);

  if ((citations || []).length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        No evidence citations on this case yet.
      </p>
    );
  }

  return (
    <ol className="relative flex flex-col gap-4 border-l border-border pl-5">
      {items.map((item, idx) => {
        if (item.type === "date") {
          return (
            <li
              key={`ev-date-${item.date}-${idx}`}
              className="relative -ml-5 flex items-center gap-2 pl-0"
            >
              <span className="size-2.5 shrink-0 rounded-full bg-primary" />
              <span className="text-sm font-semibold text-primary">{item.date}</span>
              <Separator className="flex-1" />
            </li>
          );
        }
        if (item.type === "gap") {
          return (
            <li
              key={`ev-gap-${idx}`}
              className="relative rounded-md bg-muted/50 px-3 py-2 text-sm text-muted-foreground"
            >
              — {formatEvidenceGapDuration(item.ms)} —
            </li>
          );
        }
        if (item.type === "unknown_header") {
          return (
            <li
              key={`ev-unknown-${idx}`}
              className="relative -ml-5 flex items-center gap-2 pl-0"
            >
              <span className="size-2.5 shrink-0 rounded-full bg-muted-foreground" />
              <span className="text-sm font-semibold text-muted-foreground">
                Unknown time
              </span>
              <Separator className="flex-1" />
            </li>
          );
        }
        return (
          <li
            key={`ev-${item.citation.type}-${item.citation.id}-${idx}`}
            className="relative flex flex-col gap-2"
          >
            <span className="absolute -left-[1.45rem] top-1.5 size-2.5 rounded-full border-2 border-background bg-primary" />
            <EvidenceCitationCard
              orgId={orgId}
              citation={item.citation}
              caseId={caseId}
              caseTitle={caseTitle}
            />
          </li>
        );
      })}
    </ol>
  );
}
