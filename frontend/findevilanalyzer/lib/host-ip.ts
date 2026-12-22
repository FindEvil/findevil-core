/** Host IP display helpers for the Network tab (#582). */

const IPV4 =
  /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

export type IpScope = "private" | "public" | "loopback" | "link-local";

export interface HostNetworkFacts {
  gatewayVisibleIp: string | null;
  lastReportedIp: string | null;
  ips: Array<{ ip: string; scope: IpScope | null }>;
}

/** Unwrap a stored IP, including a Python list repr left by older sync. */
export function displayHostIp(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const text = raw.trim();
  if (!text || text === "0.0.0.0" || text === "127.0.0.1") return null;
  if (isIpAddress(text)) return text;
  const unwrapped = unwrapListRepr(text);
  if (unwrapped.length === 1 && isIpAddress(unwrapped[0])) return unwrapped[0];
  return null;
}

export function hostIpList(values: unknown): string[] {
  if (!Array.isArray(values)) return [];
  const out: string[] = [];
  for (const value of values) {
    if (typeof value !== "string") continue;
    const unwrapped = unwrapListRepr(value.trim());
    const candidates = unwrapped.length > 0 ? unwrapped : [value.trim()];
    for (const candidate of candidates) {
      const ip = displayHostIp(candidate);
      if (ip && !out.includes(ip)) out.push(ip);
    }
  }
  return out;
}

/** Static and DHCP addresses for one adapter, unwrapped and de-duplicated. */
export function adapterAddresses(iface: {
  ip_addresses?: string[];
  dhcp_ip_addresses?: string[];
}): string[] {
  return hostIpList([
    ...(iface.ip_addresses ?? []),
    ...(iface.dhcp_ip_addresses ?? []),
  ]);
}

export function ipScope(ip: string): IpScope | null {
  if (!isIpAddress(ip)) return null;
  const mapped = mappedIpv4(ip);
  if (mapped) return ipScope(mapped);
  if (ip.includes(":")) return ipv6Scope(ip);
  const [a, b] = ip.split(".").map((part) => Number(part));
  if (a === 127) return "loopback";
  if (a === 169 && b === 254) return "link-local";
  if (a === 10) return "private";
  if (a === 192 && b === 168) return "private";
  if (a === 172 && b >= 16 && b <= 31) return "private";
  return "public";
}

export function scopeLabel(scope: IpScope | null): string {
  if (scope === "private") return "Private";
  if (scope === "public") return "Public";
  if (scope === "loopback") return "Loopback";
  if (scope === "link-local") return "Link-local";
  return "—";
}

/**
 * Gateway-visible and last-reported addresses when those roles are stored.
 * Other addresses are listed with their scope label. No local-IP role is
 * inferred from private or public.
 */
export function hostNetworkFacts(input: {
  ipAddresses?: unknown;
  metadata?: Record<string, unknown> | null;
}): HostNetworkFacts {
  const ips = hostIpList(input.ipAddresses);
  const gatewayVisibleIp = firstMetadataIp(input.metadata, [
    "edr_external_ip",
    "externalIp",
    "external_ip",
  ]);
  const lastReportedIp = firstMetadataIp(input.metadata, [
    "edr_last_ip_to_mgmt",
    "lastIpToMgmt",
  ]);
  const shown = new Set(
    [gatewayVisibleIp, lastReportedIp].filter((ip): ip is string => Boolean(ip))
  );
  return {
    gatewayVisibleIp,
    lastReportedIp,
    ips: ips
      .filter((ip) => !shown.has(ip))
      .map((ip) => ({ ip, scope: ipScope(ip) })),
  };
}

function firstMetadataIp(
  metadata: Record<string, unknown> | null | undefined,
  keys: string[]
): string | null {
  if (!metadata) return null;
  for (const key of keys) {
    const value = metadata[key];
    if (typeof value === "string") {
      const ip = displayHostIp(value);
      if (ip) return ip;
    }
    if (Array.isArray(value)) {
      const ips = hostIpList(value);
      if (ips[0]) return ips[0];
    }
  }
  return null;
}

function isIpAddress(value: string): boolean {
  if (IPV4.test(value)) return true;
  if (mappedIpv4(value)) return true;
  return value.includes(":") && /^[0-9a-fA-F:]+$/.test(value) && value.split(":").length >= 3;
}

function mappedIpv4(ip: string): string | null {
  const match = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (!match || !IPV4.test(match[1])) return null;
  return match[1];
}

function ipv6Scope(ip: string): IpScope {
  const lower = ip.toLowerCase();
  if (lower === "::1") return "loopback";
  const head = lower.split(":")[0];
  if (head) {
    const first = Number.parseInt(head, 16);
    if (Number.isFinite(first) && first >= 0xfe80 && first <= 0xfebf) return "link-local";
  }
  if (lower.startsWith("fc") || lower.startsWith("fd")) return "private";
  return "public";
}

function unwrapListRepr(value: string): string[] {
  const text = value.trim();
  if (!text.startsWith("[") || !text.endsWith("]")) return [];
  const inner = text.slice(1, -1).trim();
  if (!inner) return [];
  return inner
    .split(",")
    .map((part) => part.trim().replace(/^['"]|['"]$/g, ""))
    .filter(Boolean);
}
