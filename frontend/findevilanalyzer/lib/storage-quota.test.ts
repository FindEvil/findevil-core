import { describe, expect, it } from "vitest";
import {
  clampStoragePercent,
  formatStorageQuotaLabel,
  hasStorageQuota,
  resolveStorageUsageLevel,
  STORAGE_CRITICAL_PERCENT,
  STORAGE_WARNING_PERCENT,
} from "./storage-quota";

describe("clampStoragePercent", () => {
  it("clamps to 0-100", () => {
    expect(clampStoragePercent(-5)).toBe(0);
    expect(clampStoragePercent(150)).toBe(100);
    expect(clampStoragePercent(42.7)).toBe(42.7);
  });

  it("returns 0 for nullish", () => {
    expect(clampStoragePercent(null)).toBe(0);
    expect(clampStoragePercent(undefined)).toBe(0);
  });
});

describe("resolveStorageUsageLevel", () => {
  it("returns warning at 80% and critical at 95%", () => {
    expect(resolveStorageUsageLevel(STORAGE_WARNING_PERCENT - 1)).toBe("normal");
    expect(resolveStorageUsageLevel(STORAGE_WARNING_PERCENT)).toBe("warning");
    expect(resolveStorageUsageLevel(STORAGE_CRITICAL_PERCENT - 1)).toBe("warning");
    expect(resolveStorageUsageLevel(STORAGE_CRITICAL_PERCENT)).toBe("critical");
  });
});

describe("formatStorageQuotaLabel", () => {
  it("formats used and limit", () => {
    expect(formatStorageQuotaLabel(0, 53_687_091_200)).toContain("of");
    expect(formatStorageQuotaLabel(0, 53_687_091_200)).toContain("used");
  });
});

describe("hasStorageQuota", () => {
  it("requires positive limit", () => {
    expect(hasStorageQuota(1024)).toBe(true);
    expect(hasStorageQuota(0)).toBe(false);
    expect(hasStorageQuota(undefined)).toBe(false);
  });
});
