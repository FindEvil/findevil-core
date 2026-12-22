/**
 * Falcon console hosts and deep-link to API clients & keys.
 *
 * Path verified against the live Falcon console: requesting
 * `https://falcon.us-2.crowdstrike.com/api-clients-and-keys/clients`
 * redirects to the login page with
 * `next=%2Fapi-clients-and-keys%2Fclients` (CrowdStrike Falcon console,
 * US-2 cloud). Menu label in public docs is typically
 * “Support and resources → API clients and keys”.
 */

export const FALCON_API_CLIENTS_PATH = "/api-clients-and-keys/clients";

export type FalconNamedRegion =
  | "us-1"
  | "us-2"
  | "eu-1"
  | "us-gov-1"
  | "us-gov-2";

/** Console origin (no path) for each named Falcon cloud. */
export const FALCON_CONSOLE_HOSTS: Record<FalconNamedRegion, string> = {
  "us-1": "https://falcon.crowdstrike.com",
  "us-2": "https://falcon.us-2.crowdstrike.com",
  "eu-1": "https://falcon.eu-1.crowdstrike.com",
  "us-gov-1": "https://falcon.laggar.gcw.crowdstrike.com",
  "us-gov-2": "https://falcon.us-gov-2.crowdstrike.mil",
};

/** Canonical API base URLs used to reverse-map Custom when possible. */
export const FALCON_API_BASE_URLS: Record<FalconNamedRegion, string> = {
  "us-1": "https://api.crowdstrike.com",
  "us-2": "https://api.us-2.crowdstrike.com",
  "eu-1": "https://api.eu-1.crowdstrike.com",
  "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
  "us-gov-2": "https://api.us-gov-2.crowdstrike.mil",
};

const NAMED_REGIONS = Object.keys(FALCON_CONSOLE_HOSTS) as FalconNamedRegion[];

function normalizeBaseUrl(url: string | undefined): string {
  return (url || "").trim().replace(/\/+$/, "").toLowerCase();
}

export function isFalconNamedRegion(region: string | undefined): region is FalconNamedRegion {
  return Boolean(region && region in FALCON_CONSOLE_HOSTS);
}

/**
 * If a Custom API base URL exactly matches a known cloud, return that region.
 * Otherwise return null (link should be hidden).
 */
export function namedRegionFromApiBaseUrl(
  apiBaseUrl: string | undefined
): FalconNamedRegion | null {
  const normalized = normalizeBaseUrl(apiBaseUrl);
  if (!normalized) return null;
  for (const code of NAMED_REGIONS) {
    if (FALCON_API_BASE_URLS[code].toLowerCase() === normalized) {
      return code;
    }
  }
  return null;
}

/**
 * Build the Falcon console “API clients and keys” URL for the selected region.
 * Returns null for Custom unless the custom API URL clearly maps to a named cloud.
 */
export function falconApiClientsConsoleUrl(
  region: string | undefined,
  apiBaseUrl?: string
): string | null {
  let named: FalconNamedRegion | null = null;
  if (isFalconNamedRegion(region)) {
    named = region;
  } else if (region === "custom" || !region) {
    named = namedRegionFromApiBaseUrl(apiBaseUrl);
  }
  if (!named) return null;
  return `${FALCON_CONSOLE_HOSTS[named]}${FALCON_API_CLIENTS_PATH}`;
}
