import { formatBytes } from "@/lib/utils";

export type StorageUsageLevel = "normal" | "warning" | "critical";

export const STORAGE_WARNING_PERCENT = 80;
export const STORAGE_CRITICAL_PERCENT = 95;

export function clampStoragePercent(percent: number | undefined | null): number {
  if (percent == null || Number.isNaN(percent)) return 0;
  return Math.min(100, Math.max(0, percent));
}

export function resolveStorageUsageLevel(percent: number): StorageUsageLevel {
  if (percent >= STORAGE_CRITICAL_PERCENT) return "critical";
  if (percent >= STORAGE_WARNING_PERCENT) return "warning";
  return "normal";
}

export function formatStorageQuotaLabel(usedBytes: number, limitBytes: number): string {
  return `${formatBytes(usedBytes)} of ${formatBytes(limitBytes)} used`;
}

export function hasStorageQuota(limitBytes: number | undefined | null): boolean {
  return limitBytes != null && limitBytes > 0;
}
