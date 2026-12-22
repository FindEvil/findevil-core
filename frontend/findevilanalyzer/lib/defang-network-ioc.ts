/**
 * Client-side defanging for network IOCs, aligned with
 * backend `processor.investigation_assistant.case_narrative.defang_*`.
 */

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

/** Defang an IPv4 by replacing the last '.' with '[.]'. */
export function defangIpv4(ip: string): string {
  const value = (ip || "").trim();
  if (!value || value.includes("[.]")) return value;
  if (!value.includes(".")) return value;
  const idx = value.lastIndexOf(".");
  return `${value.slice(0, idx)}[.]${value.slice(idx + 1)}`;
}

/** Defang a URL: http(s)→hxxp(s) and at least one host '.' → '[.]'. */
export function defangUrl(url: string): string {
  const value = (url || "").trim();
  if (!value) return value;
  const out = value.replace(/^https:\/\//i, "hxxps://").replace(/^http:\/\//i, "hxxp://");
  if (out.includes("[.]")) return out;
  const match = /^(hxxps?:\/\/)([^/?#]+)(.*)$/i.exec(out);
  if (!match) return out;
  const [, scheme, hostport, rest] = match;
  if (hostport.startsWith("[")) return out; // IPv6 literal
  let host = hostport;
  let port = "";
  if (hostport.includes(":")) {
    const idx = hostport.lastIndexOf(":");
    const maybePort = hostport.slice(idx + 1);
    if (/^\d+$/.test(maybePort)) {
      host = hostport.slice(0, idx);
      port = `:${maybePort}`;
    }
  }
  if (IPV4_RE.test(host)) {
    host = defangIpv4(host);
  } else if (host.includes(".")) {
    const dot = host.lastIndexOf(".");
    host = `${host.slice(0, dot)}[.]${host.slice(dot + 1)}`;
  }
  return `${scheme}${host}${port}${rest}`;
}

/**
 * Defang a network IOC for display.
 * IPs / URLs / hostnames get one host-dot defang; usernames and other
 * non-network strings are left unchanged.
 */
export function defangNetworkIoc(value: string): string {
  const trimmed = (value || "").trim();
  if (!trimmed || trimmed.includes("\\")) return trimmed;
  if (/^https?:\/\//i.test(trimmed) || /^hxxps?:\/\//i.test(trimmed)) {
    return defangUrl(trimmed);
  }
  if (IPV4_RE.test(trimmed)) {
    return defangIpv4(trimmed);
  }
  if (
    trimmed.includes(".") &&
    !trimmed.includes("[.]") &&
    /^[A-Za-z0-9][A-Za-z0-9._-]{1,253}$/.test(trimmed) &&
    !trimmed.endsWith(".")
  ) {
    const idx = trimmed.lastIndexOf(".");
    const head = trimmed.slice(0, idx);
    const tail = trimmed.slice(idx + 1);
    if (head && tail) return `${head}[.]${tail}`;
  }
  return trimmed;
}

/** Defang when the IOC type is a network indicator; otherwise return as-is. */
export function defangIndicatorValue(iocType: string | undefined, value: string): string {
  const kind = (iocType || "").toLowerCase().trim();
  if (["ip", "ipv4", "url", "uri", "hostname", "domain", "host", "fqdn"].includes(kind)) {
    return defangNetworkIoc(value);
  }
  // Unknown type: still defang if it clearly looks like a network IOC.
  return defangNetworkIoc(value);
}
