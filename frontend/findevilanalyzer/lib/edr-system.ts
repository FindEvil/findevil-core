/**
 * Helpers for EDR-enriched system rows (e.g. CrowdStrike Falcon sync).
 */

import { formatDistanceToNow, formatDistanceToNowStrict } from "date-fns";
import { formatTimestamp } from "@/lib/user-activity";

export interface EdrSystemMetadata {
  edr_platform?: string;
  edr_system_id?: string;
  /** Falcon device last_seen — when the sensor last checked in. */
  last_edr_sync?: string;
  edr_online_state?: string;
  edr_status?: string;
  edr_sensor_status?: string;
}

export function getEdrMetadata(
  system: { system_metadata?: Record<string, unknown> | null }
): EdrSystemMetadata {
  const sm = (system.system_metadata || {}) as EdrSystemMetadata;
  return sm;
}

export function getEdrLastSeenIso(
  system: { system_metadata?: Record<string, unknown> | null }
): string | null {
  const raw = getEdrMetadata(system).last_edr_sync;
  if (typeof raw !== "string" || !raw.trim()) return null;
  return raw.trim();
}

/** Absolute time plus relative suffix when parseable. */
export function formatEdrLastSeen(iso: string | null | undefined): string {
  if (!iso) return "—";
  const absolute = formatTimestamp(iso);
  if (absolute === "—") return iso;
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return absolute;
    const relative = formatDistanceToNow(d, { addSuffix: true });
    return `${absolute} (${relative})`;
  } catch {
    return absolute;
  }
}

/** Relative-only last seen for dense chrome (Host summary strip). */
export function formatEdrLastSeenCompact(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return formatEdrLastSeen(iso);
    // Strict form avoids long "less than a minute ago" in the summary strip.
    return formatDistanceToNowStrict(d, { addSuffix: true });
  } catch {
    return formatEdrLastSeen(iso);
  }
}

export function isEdrManagedSystem(
  system: { system_info_source?: string; system_metadata?: Record<string, unknown> | null }
): boolean {
  if (system.system_info_source === "edr_api") return true;
  const sm = getEdrMetadata(system);
  return Boolean(sm.edr_platform || sm.edr_system_id);
}
