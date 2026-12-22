import { describe, expect, it } from "vitest";
import type { Citation } from "@/forensics-ai/lib/investigation-assistant-api";
import {
  buildCaseEvidenceTimelineItems,
  formatEvidenceGapDuration,
  sortCitationsByEvidenceTime,
} from "@/lib/case-evidence-timeline";

function cite(
  id: string,
  time?: string,
  overrides: Partial<Citation> = {}
): Citation {
  return {
    type: "document",
    id,
    organization_id: 6,
    time,
    ...overrides,
  };
}

describe("sortCitationsByEvidenceTime", () => {
  it("sorts oldest to newest by forensic time", () => {
    const sorted = sortCitationsByEvidenceTime([
      cite("c", "2024-06-02T12:00:00Z"),
      cite("a", "2024-06-01T08:00:00Z"),
      cite("b", "2024-06-01T18:00:00Z"),
    ]);
    expect(sorted.map((c) => c.id)).toEqual(["a", "b", "c"]);
  });

  it("places missing or unparseable times last", () => {
    const sorted = sortCitationsByEvidenceTime([
      cite("no-time"),
      cite("bad", "not-a-date"),
      cite("early", "2024-01-01T00:00:00Z"),
      cite("late", "2024-01-02T00:00:00Z"),
    ]);
    expect(sorted.map((c) => c.id)).toEqual([
      "early",
      "late",
      "no-time",
      "bad",
    ]);
  });
});

describe("buildCaseEvidenceTimelineItems", () => {
  it("emits date headers and events in chronological order", () => {
    const items = buildCaseEvidenceTimelineItems([
      cite("b", "2024-06-01T10:30:00Z"),
      cite("a", "2024-06-01T10:00:00Z"),
    ]);
    expect(items.map((i) => i.type)).toEqual(["date", "event", "event"]);
    expect(items[0]).toMatchObject({ type: "date", date: "2024-06-01" });
    expect(items[1]).toMatchObject({ type: "event", citation: { id: "a" } });
    expect(items[2]).toMatchObject({ type: "event", citation: { id: "b" } });
  });

  it("adds a new date header when the calendar day changes", () => {
    const items = buildCaseEvidenceTimelineItems([
      cite("b", "2024-06-02T10:00:00Z"),
      cite("a", "2024-06-01T09:00:00Z"),
    ]);
    const dates = items.filter((i) => i.type === "date");
    expect(dates).toEqual([
      { type: "date", date: "2024-06-01" },
      { type: "date", date: "2024-06-02" },
    ]);
  });

  it("inserts gap markers when elapsed time exceeds threshold", () => {
    const hour = 60 * 60 * 1000;
    const items = buildCaseEvidenceTimelineItems(
      [
        cite("a", "2024-06-01T10:00:00Z"),
        cite("b", "2024-06-01T12:30:00Z"),
      ],
      hour
    );
    const gap = items.find((i) => i.type === "gap");
    expect(gap).toMatchObject({ type: "gap" });
    if (gap?.type === "gap") {
      expect(gap.ms).toBe(2.5 * hour);
    }
  });

  it("groups unknown times under a trailing unknown header", () => {
    const items = buildCaseEvidenceTimelineItems([
      cite("timed", "2024-06-01T10:00:00Z"),
      cite("mystery"),
    ]);
    expect(items.map((i) => i.type)).toEqual([
      "date",
      "event",
      "unknown_header",
      "event",
    ]);
    expect(items[3]).toMatchObject({ type: "event", citation: { id: "mystery" } });
  });
});

describe("formatEvidenceGapDuration", () => {
  it("formats hours and days", () => {
    expect(formatEvidenceGapDuration(90 * 60 * 1000)).toBe("2 hours");
    expect(formatEvidenceGapDuration(2 * 24 * 60 * 60 * 1000)).toBe("2 days");
  });
});
