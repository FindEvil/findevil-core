import type { Citation } from "@/forensics-ai/lib/investigation-assistant-api";

/** Default gap threshold matching IncidentTimelineView (1 hour). */
export const CASE_EVIDENCE_GAP_THRESHOLD_MS = 60 * 60 * 1000;

export type CaseEvidenceTimelineItem =
  | { type: "date"; date: string }
  | { type: "gap"; ms: number }
  | { type: "unknown_header" }
  | { type: "event"; citation: Citation; index: number };

function parseEvidenceTimeMs(time: string | undefined): number | null {
  if (!time) return null;
  const ms = Date.parse(time);
  return Number.isFinite(ms) ? ms : null;
}

function getDatePart(timestamp: string): string {
  if (!timestamp) return "";
  return timestamp.split("T")[0] || timestamp.slice(0, 10);
}

/** Sort citations oldest→newest by forensic `time`; unknown/unparseable last. */
export function sortCitationsByEvidenceTime(citations: Citation[]): Citation[] {
  return [...citations].sort((a, b) => {
    const ta = parseEvidenceTimeMs(a.time);
    const tb = parseEvidenceTimeMs(b.time);
    if (ta == null && tb == null) return 0;
    if (ta == null) return 1;
    if (tb == null) return -1;
    if (ta !== tb) return ta - tb;
    return String(a.id).localeCompare(String(b.id));
  });
}

export function formatEvidenceGapDuration(ms: number): string {
  if (ms < 60 * 1000) return `${Math.round(ms / 1000)} seconds`;
  if (ms < 60 * 60 * 1000) return `${Math.round(ms / (60 * 1000))} minutes`;
  if (ms < 24 * 60 * 60 * 1000) {
    return `${Math.round(ms / (60 * 60 * 1000))} hours`;
  }
  return `${Math.round(ms / (24 * 60 * 60 * 1000))} days`;
}

/**
 * Build date headers + gap markers + events for case evidence citations,
 * sorted by forensic event time (ascending). Unknown times group at the end.
 */
export function buildCaseEvidenceTimelineItems(
  citations: Citation[],
  gapThresholdMs: number = CASE_EVIDENCE_GAP_THRESHOLD_MS
): CaseEvidenceTimelineItem[] {
  const sorted = sortCitationsByEvidenceTime(citations);
  const timed: { citation: Citation; index: number; ms: number; date: string }[] =
    [];
  const unknown: { citation: Citation; index: number }[] = [];

  sorted.forEach((citation, index) => {
    const ms = parseEvidenceTimeMs(citation.time);
    if (ms == null || !citation.time) {
      unknown.push({ citation, index });
      return;
    }
    timed.push({
      citation,
      index,
      ms,
      date: getDatePart(citation.time),
    });
  });

  const items: CaseEvidenceTimelineItem[] = [];
  let lastDate = "";
  let lastTs = 0;

  for (let i = 0; i < timed.length; i++) {
    const row = timed[i];
    if (row.date && row.date !== lastDate) {
      items.push({ type: "date", date: row.date });
      lastDate = row.date;
    }
    if (i > 0 && row.ms - lastTs >= gapThresholdMs) {
      items.push({ type: "gap", ms: row.ms - lastTs });
    }
    items.push({ type: "event", citation: row.citation, index: row.index });
    lastTs = row.ms;
  }

  if (unknown.length > 0) {
    items.push({ type: "unknown_header" });
    for (const row of unknown) {
      items.push({ type: "event", citation: row.citation, index: row.index });
    }
  }

  return items;
}
