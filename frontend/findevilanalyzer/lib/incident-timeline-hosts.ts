import type { SearchResult } from "@/components/SearchResults";

/** KAPE-style collection folder: YYYYMMDDHHMMSS-HOSTNAME */
const COLLECTION_PREFIX_RE = /^\d{14}-/;

export type IncidentTimelineCatalogHost = {
  id: number;
  name: string;
  hostname?: string;
  folder_path?: string;
};

/** Labels an analyst or ES might use for the same Host. */
export function hostNameAliases(host: string): string[] {
  const raw = host.trim();
  if (!raw) return [];
  const aliases = new Set<string>([raw]);
  const stripped = raw.replace(COLLECTION_PREFIX_RE, "");
  if (stripped && stripped !== raw) aliases.add(stripped);
  const firstLabel = stripped.split(".")[0]?.trim();
  if (firstLabel) aliases.add(firstLabel);
  return Array.from(aliases);
}

function catalogAliases(system: IncidentTimelineCatalogHost): string[] {
  return [system.name, system.hostname, system.folder_path].flatMap((value) =>
    value ? hostNameAliases(value) : []
  );
}

/**
 * Map an Incident Timeline picker / ES system_name to a Host in the org catalog.
 * Prefers an exact name/hostname/folder_path hit; then collection-prefix / FQDN aliases.
 * Ambiguous alias matches return undefined so we do not attach the wrong system_id.
 */
export function matchSystemForIncidentHost(
  host: string,
  systems: IncidentTimelineCatalogHost[]
): IncidentTimelineCatalogHost | undefined {
  const wanted = host.trim();
  if (!wanted || !systems.length) return undefined;

  const exact = systems.filter((system) =>
    [system.name, system.hostname, system.folder_path].some(
      (value) => value && value === wanted
    )
  );
  if (exact.length === 1) return exact[0];
  if (exact.length > 1) return undefined;

  const wantedAliases = new Set(
    hostNameAliases(wanted).map((alias) => alias.toLowerCase())
  );
  const aliased = systems.filter((system) =>
    catalogAliases(system).some((alias) =>
      wantedAliases.has(alias.toLowerCase())
    )
  );
  if (aliased.length === 1) return aliased[0];
  return undefined;
}

/** Unique Host names on Incident Timeline records, sorted. Empty names omitted. */
export function taggedHostNames(events: SearchResult[]): string[] {
  const names = new Set<string>();
  for (const event of events) {
    const host = String(event._source?.system_name || "").trim();
    if (host) names.add(host);
  }
  return Array.from(names).sort((a, b) => a.localeCompare(b));
}

/**
 * Page filter only. Nothing selected means All Hosts.
 * Does not change the attached Incident Timeline (full Organization set).
 */
export function filterIncidentEventsByHosts(
  events: SearchResult[],
  selectedHostNames: string[]
): SearchResult[] {
  if (selectedHostNames.length === 0) return events;
  const wanted = new Set(selectedHostNames);
  return events.filter((event) =>
    wanted.has(String(event._source?.system_name || "").trim())
  );
}
