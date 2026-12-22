import { describe, expect, it } from "vitest";
import {
  DEFAULT_KEEP_OPEN_SELECTOR,
  shouldKeepDetailSheetOpen,
} from "@/components/ResizableDetailSheet";

describe("shouldKeepDetailSheetOpen", () => {
  it("keeps the sheet open when clicking inside a selectable row", () => {
    const fakeTarget = {
      closest: (selector: string) =>
        selector === DEFAULT_KEEP_OPEN_SELECTOR ? {} : null,
    } as unknown as EventTarget;

    expect(shouldKeepDetailSheetOpen(fakeTarget, DEFAULT_KEEP_OPEN_SELECTOR)).toBe(true);
  });

  it("closes normally when clicking outside selectable rows", () => {
    const fakeTarget = {
      closest: () => null,
    } as unknown as EventTarget;

    expect(shouldKeepDetailSheetOpen(fakeTarget, DEFAULT_KEEP_OPEN_SELECTOR)).toBe(false);
  });

  it("returns false when selector is disabled or target cannot match selectors", () => {
    const fakeTarget = {
      closest: () => ({}),
    } as unknown as EventTarget;

    expect(shouldKeepDetailSheetOpen(fakeTarget, null)).toBe(false);
    expect(shouldKeepDetailSheetOpen(null, DEFAULT_KEEP_OPEN_SELECTOR)).toBe(false);
    expect(shouldKeepDetailSheetOpen({} as EventTarget, DEFAULT_KEEP_OPEN_SELECTOR)).toBe(
      false
    );
  });
});
