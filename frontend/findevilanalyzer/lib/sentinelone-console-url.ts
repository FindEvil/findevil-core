/**
 * SentinelOne console host helpers and Service Users deep-link builder.
 *
 * Path confirmed from the console (issue #323 comment): Settings → Users →
 * Service Users at `/settings/users/service-users` with site scope query
 * params. Keep the path in one constant so it is easy to change.
 *
 * Placeholders only in tests/docs: contoso, usea1-contoso.sentinelone.net.
 */

/** Single constant for the Service Users console path (easy to change). */
export const SENTINELONE_SERVICE_USERS_PATH = "/settings/users/service-users";

export const SENTINELONE_SERVICE_USERS_LINK_ATTRS = {
  target: "_blank",
  rel: "noopener noreferrer",
} as const;

/**
 * Plain instruction shown before a site is chosen (no deep link yet).
 * Connect form (#466) should render this instead of an <a>.
 */
export const SENTINELONE_SERVICE_USERS_INSTRUCTION =
  "After you choose a site, a link to Service Users for that site will appear here. Until then, open Settings → Users → Service Users in the SentinelOne console for the client's site.";

export type SentinelOneHostSelection = "console_url" | "custom";

const ALLOWED_SUFFIXES = [".sentinelone.net", ".sentinelone.com"] as const;

function strip(url: string | undefined | null): string {
  return (url || "").trim();
}

function looksLikeHostOnly(value: string): boolean {
  if (value.startsWith("//")) return false;
  if (value.includes("://")) return false;
  if (value.includes("/") || value.includes("?") || value.includes("#")) {
    return false;
  }
  return Boolean(value) && value.includes(".");
}

export function isRecognizedSentinelOneHost(host: string | undefined | null): boolean {
  const hostname = strip(host).toLowerCase().replace(/\.$/, "");
  if (!hostname) return false;
  // Require a real hostname — reject protocol-relative leftovers or paths that
  // merely end with a vendor suffix.
  if (hostname.includes("/") || hostname.startsWith(".") || hostname.includes(" ")) {
    return false;
  }
  if (hostname === "sentinelone.net" || hostname === "sentinelone.com") {
    return false;
  }
  return ALLOWED_SUFFIXES.some((suffix) => hostname.endsWith(suffix));
}

/**
 * Normalize a pasted console URL or hostname to an https origin.
 * Throws Error with a plain message on http, protocol-relative //, credentials,
 * or non-default port.
 */
export function normalizeSentinelOneConsoleUrl(raw: string | undefined | null): string {
  let text = strip(raw);
  if (!text) {
    throw new Error("Console host is required.");
  }
  // Match backend: protocol-relative inputs must not silently become https.
  if (text.startsWith("//")) {
    throw new Error("SentinelOne console URL must use https.");
  }
  if (looksLikeHostOnly(text)) {
    text = `https://${text}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(text);
  } catch {
    throw new Error("SentinelOne console URL is not valid.");
  }

  if (parsed.protocol !== "https:") {
    throw new Error("SentinelOne console URL must use https.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("SentinelOne console URL must not include credentials.");
  }
  if (parsed.port && parsed.port !== "443") {
    throw new Error("SentinelOne console URL must use the default HTTPS port.");
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) {
    throw new Error("SentinelOne console URL is missing a host.");
  }
  return `https://${host}`;
}

/** Validate a recognized console URL (.sentinelone.net / .sentinelone.com). */
export function validateSentinelOneConsoleUrl(raw: string | undefined | null): string {
  const origin = normalizeSentinelOneConsoleUrl(raw);
  const host = new URL(origin).hostname;
  if (!isRecognizedSentinelOneHost(host)) {
    throw new Error(
      "SentinelOne console host must end in .sentinelone.net or .sentinelone.com."
    );
  }
  return origin;
}

/**
 * Validate a Custom (advanced) origin. Requires https, rejects credentials,
 * and is admin-only. Host need not be a public .sentinelone.* domain.
 */
export function validateCustomSentinelOneConsoleUrl(
  raw: string | undefined | null,
  options: { isAdmin?: boolean } = {}
): string {
  if (!options.isAdmin) {
    throw new Error("Custom (advanced) console hosts are available to admins only.");
  }
  if (!strip(raw)) {
    throw new Error("Custom console host is required when selection is Custom.");
  }
  return normalizeSentinelOneConsoleUrl(raw);
}

/** Map a stored base_url to a UI selection. No stored S1 data to migrate yet. */
export function selectionFromBaseUrl(
  baseUrl: string | undefined | null
): SentinelOneHostSelection {
  const text = strip(baseUrl);
  if (!text) return "custom";
  try {
    validateSentinelOneConsoleUrl(text);
    return "console_url";
  } catch {
    return "custom";
  }
}

function hostnameFromConsoleInput(raw: string | undefined | null): string | null {
  const text = strip(raw);
  if (!text) return null;
  // URL-like inputs (including protocol-relative //…) go through normalize so
  // invalid schemes cannot yield a spoofed region prefix via endsWith.
  if (text.startsWith("//") || text.includes("://") || !looksLikeHostOnly(text)) {
    try {
      return new URL(normalizeSentinelOneConsoleUrl(text)).hostname;
    } catch {
      return null;
    }
  }
  return text.toLowerCase().replace(/\.$/, "");
}

/** Region prefix embedded in the hostname (e.g. usea1 from usea1-contoso…). */
export function regionPrefixFromHost(hostOrOrigin: string | undefined | null): string | null {
  const hostname = hostnameFromConsoleInput(hostOrOrigin);
  if (!hostname || !isRecognizedSentinelOneHost(hostname)) return null;
  let left = hostname;
  for (const suffix of ALLOWED_SUFFIXES) {
    if (left.endsWith(suffix)) {
      left = left.slice(0, -suffix.length);
      break;
    }
  }
  left = left.replace(/\.$/, "");
  if (!left || !left.includes("-")) return null;
  const prefix = left.split("-", 1)[0]?.trim();
  return prefix || null;
}

function isNumericSiteId(siteId: string | number | undefined | null): boolean {
  if (siteId === undefined || siteId === null) return false;
  const text = String(siteId).trim();
  if (!text) return false;
  return /^\d+$/.test(text);
}

/**
 * Build the Service Users deep link for a saved console origin + site id.
 * Returns null for an invalid host, Custom selection, or missing / non-numeric
 * site id (UI should show SENTINELONE_SERVICE_USERS_INSTRUCTION instead).
 */
export function sentinelOneServiceUsersUrl(
  consoleOrigin: string | undefined | null,
  siteId: string | number | undefined | null,
  selection?: SentinelOneHostSelection | string | null
): string | null {
  if (selection === "custom") return null;
  if (!isNumericSiteId(siteId)) return null;

  let origin: string;
  try {
    origin = validateSentinelOneConsoleUrl(consoleOrigin);
  } catch {
    return null;
  }

  const params = new URLSearchParams({
    _scopeId: String(siteId).trim(),
    _scopeLevel: "site",
    _categoryId: "settingsUserManagement",
  });
  return `${origin}${SENTINELONE_SERVICE_USERS_PATH}?${params.toString()}`;
}

export type SentinelOneServiceUsersHelp =
  | {
      kind: "link";
      href: string;
      target: typeof SENTINELONE_SERVICE_USERS_LINK_ATTRS.target;
      rel: typeof SENTINELONE_SERVICE_USERS_LINK_ATTRS.rel;
    }
  | { kind: "instruction"; text: string };

/**
 * Help content for the connect tip: either a deep link (with safe link props)
 * or the plain instruction shown before a site is chosen / for Custom /
 * invalid hosts.
 */
export function sentinelOneServiceUsersHelp(
  consoleOrigin: string | undefined | null,
  siteId: string | number | undefined | null,
  selection?: SentinelOneHostSelection | string | null
): SentinelOneServiceUsersHelp {
  const href = sentinelOneServiceUsersUrl(consoleOrigin, siteId, selection);
  if (href) {
    return {
      kind: "link",
      href,
      target: SENTINELONE_SERVICE_USERS_LINK_ATTRS.target,
      rel: SENTINELONE_SERVICE_USERS_LINK_ATTRS.rel,
    };
  }
  return { kind: "instruction", text: SENTINELONE_SERVICE_USERS_INSTRUCTION };
}
