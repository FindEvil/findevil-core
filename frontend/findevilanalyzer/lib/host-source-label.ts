/** Friendly Host Source labels (#576 / #581). */

export function friendlyHostSource(
  source?: string | null,
  platform?: string | null
): string {
  const raw = (source || "").trim();
  if (!raw) return "—";
  const lower = raw.toLowerCase();
  if (lower === "manual" || lower === "offline" || lower === "upload") {
    return "Offline upload";
  }
  if (lower === "registry" || lower.startsWith("registry")) return "Registry Analysis";
  if (lower === "edr_api") {
    const vendor = (platform || "").trim();
    if (vendor === "CrowdStrike" || vendor === "CrowdStrike Falcon") {
      return "CrowdStrike Falcon";
    }
    if (vendor === "SentinelOne") return "SentinelOne";
    if (vendor === "Velociraptor") return "Velociraptor";
    return "EDR API";
  }
  return raw;
}

export function hostMetadataString(
  metadata: Record<string, unknown> | null | undefined,
  key: string
): string | null {
  const value = metadata?.[key];
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}
