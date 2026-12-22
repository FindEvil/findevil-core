import { afterEach, describe, expect, it, vi } from "vitest";
import { formatEdrLastSeen, formatEdrLastSeenCompact } from "./edr-system";

describe("formatEdrLastSeenCompact", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("returns em dash for empty input", () => {
    expect(formatEdrLastSeenCompact(null)).toBe("—");
    expect(formatEdrLastSeenCompact(undefined)).toBe("—");
    expect(formatEdrLastSeenCompact("")).toBe("—");
  });

  it("uses relative-only wording for a dense summary strip", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-14T12:00:00.000Z"));
    expect(formatEdrLastSeenCompact("2026-12-14T11:55:00.000Z")).toBe(
      "5 minutes ago"
    );
    expect(formatEdrLastSeenCompact("2026-12-14T11:59:30.000Z")).toBe(
      "30 seconds ago"
    );
    expect(formatEdrLastSeen("2026-12-14T11:55:00.000Z")).toContain("(");
  });
});
