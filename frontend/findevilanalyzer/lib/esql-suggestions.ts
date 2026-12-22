import { getArtifactInfo, resolveArtifactIndexForDetails } from "@/lib/artifacts";

export const KNOWN_ESQL_INDICES = [
  "mft",
  "evtx",
  "registry",
  "usnjrnl",
  "logfile",
  "prefetch",
  "amcache",
  "shimcache",
  "defender",
  "powershell",
  "useraccesslogging",
  "shellbags",
  "lnk",
  "browser_activity",
  "activities_cache",
  "srum",
  "mpenginedb",
  "iis",
  "jumplist",
  "memory",
] as const;

export type EsqlSuggestionKind =
  | "index"
  | "command"
  | "field"
  | "case_value"
  | "host_value"
  | "starter";

export interface EsqlSuggestion {
  id: string;
  label: string;
  insertText: string;
  description?: string;
  group: string;
  badge?: string;
  artifactIndex?: string;
  kind: EsqlSuggestionKind;
}

export interface EsqlCompletionContext {
  kind: EsqlSuggestionKind;
  prefix: string;
  replaceStart: number;
  replaceEnd: number;
}

export interface EsqlHostOption {
  name: string;
  count: number;
}

export interface EsqlSuggestionOptions {
  context: EsqlCompletionContext;
  queryText: string;
  availableArtifacts: string[];
  artifactCounts: Record<string, number>;
  availableHosts: EsqlHostOption[];
  caseName?: string | null;
  pageSize: number;
  limit?: number;
}

interface EsqlCommandDef {
  name: string;
  description: string;
}

const ESQL_COMMANDS: EsqlCommandDef[] = [
  { name: "WHERE", description: "Filter rows with a condition" },
  { name: "SORT", description: "Order rows by one or more fields" },
  { name: "LIMIT", description: "Cap the number of returned rows" },
  { name: "KEEP", description: "Select only specific columns" },
  { name: "DROP", description: "Exclude specific columns" },
  { name: "STATS", description: "Aggregate rows (COUNT, MAX, ...)" },
  { name: "EVAL", description: "Compute derived fields" },
  { name: "MV_EXPAND", description: "Expand multivalue fields into rows" },
];

interface EsqlFieldDef {
  name: string;
  description: string;
}

const COMMON_FIELDS: EsqlFieldDef[] = [
  { name: "@timestamp", description: "Event timestamp (UTC)" },
  { name: "case_name", description: "Case / organization identifier" },
  { name: "system_name", description: "Endpoint hostname" },
  { name: "tags", description: "Analyst verdict tags (m/s/g)" },
];

const ARTIFACT_FIELDS: Record<string, EsqlFieldDef[]> = {
  evtx: [
    { name: "event.code", description: "Windows Event ID" },
    { name: "event.provider", description: "Event provider name" },
    { name: "event.channel", description: "Windows log channel" },
    { name: "process.name", description: "Process executable name" },
    { name: "process.cmd_line", description: "Process command line" },
    { name: "process.command_line", description: "Process command line (PS)" },
    { name: "process.pid", description: "Process ID" },
    { name: "actor.user.name", description: "Acting user account" },
    { name: "file.path", description: "Referenced file path" },
    { name: "dst_endpoint.ip", description: "Destination IP address" },
    { name: "message", description: "Formatted event message" },
  ],
  mft: [
    { name: "file.name", description: "File or directory name" },
    { name: "file.path", description: "Full NTFS path" },
    { name: "file.size", description: "File size in bytes" },
    { name: "filename", description: "Legacy filename field" },
    { name: "reference_number", description: "MFT record reference" },
    { name: "in_use", description: "Record allocation flag" },
  ],
  usnjrnl: [
    { name: "file.name", description: "Changed file name" },
    { name: "file.path", description: "File path" },
    { name: "unmapped.reason", description: "USN change reason" },
    { name: "reference_number", description: "MFT entry reference" },
  ],
  registry: [
    { name: "key_path", description: "Registry key path" },
    { name: "value_name", description: "Registry value name" },
    { name: "data", description: "Registry value data" },
    { name: "reg_key.path", description: "Normalized key path" },
    { name: "reg_value.name", description: "Normalized value name" },
    { name: "hive_source", description: "Registry hive file" },
  ],
  prefetch: [
    { name: "file.name", description: "Prefetch file or executable" },
    { name: "process.name", description: "Executed binary name" },
    { name: "unmapped.run_count", description: "Execution count" },
    { name: "hash", description: "Prefetch hash" },
  ],
  powershell: [
    { name: "process.command_line", description: "PowerShell command" },
    { name: "process.cmd_line", description: "PowerShell command line" },
    { name: "actor.user.name", description: "User account" },
    { name: "file.path", description: "Script or host path" },
  ],
  amcache: [
    { name: "file.name", description: "Executable or file name" },
    { name: "file.path", description: "Full file path" },
    { name: "file.hashes.value", description: "SHA-1 hash" },
    { name: "package.name", description: "Installed app name" },
    { name: "package.vendor_name", description: "Publisher / vendor" },
  ],
  shimcache: [
    { name: "path", description: "Executed file path" },
    { name: "position", description: "Cache entry position" },
    { name: "executed", description: "Execution flag" },
    { name: "control_set", description: "ControlSet source" },
  ],
  srum: [
    { name: "process.name", description: "Application / executable" },
    { name: "actor.user.name", description: "User account / SID" },
    { name: "unmapped.provider", description: "SRUM provider table" },
    { name: "dst_endpoint.ip", description: "Remote endpoint IP" },
  ],
  jumplist: [
    { name: "file.path", description: "Target file path" },
    { name: "unmapped.destlist_path", description: "DestList target path" },
    { name: "unmapped.app_name", description: "Owning application" },
    { name: "unmapped.jumplist_type", description: "Automatic or custom" },
    { name: "actor.user.name", description: "User account" },
  ],
  browser_activity: [
    { name: "url", description: "Visited or downloaded URL" },
    { name: "http_request.url.text", description: "Request URL text" },
    { name: "file.name", description: "Downloaded filename" },
    { name: "actor.user.name", description: "Browser user" },
  ],
  activities_cache: [
    { name: "activity_name", description: "Windows Timeline activity" },
    { name: "process.name", description: "Application name" },
    { name: "file.path", description: "Associated file path" },
    { name: "actor.user.name", description: "User account" },
  ],
  iis: [
    { name: "http_request.http_method", description: "HTTP method" },
    { name: "http_request.url.path", description: "Request URI path" },
    { name: "http_response.code", description: "HTTP status code" },
    { name: "src_endpoint.ip", description: "Client IP address" },
    { name: "http_request.user_agent", description: "User-Agent header" },
  ],
  lnk: [
    { name: "file.name", description: "Shortcut file name" },
    { name: "file.path", description: "Shortcut path" },
    { name: "unmapped.local_base_path", description: "Target local path" },
    { name: "unmapped.working_dir", description: "Working directory" },
  ],
  defender: [
    { name: "finding.title", description: "Detection / threat title" },
    { name: "process.name", description: "Process image" },
    { name: "file.path", description: "Scanned file path" },
    { name: "message", description: "Defender event message" },
  ],
  mpenginedb: [
    { name: "process.file.name", description: "Executable name" },
    { name: "process.cmd_line", description: "Process command line" },
    { name: "file.path", description: "File path" },
    { name: "message", description: "Engine record message" },
  ],
  useraccesslogging: [
    { name: "src_endpoint.ip", description: "Client IP address" },
    { name: "actor.user.name", description: "Authenticated user" },
    { name: "unmapped.role_name", description: "Server role name" },
  ],
  shellbags: [
    { name: "file.path", description: "Browsed folder path" },
    { name: "key_path", description: "ShellBags registry key" },
    { name: "actor.user.name", description: "User profile" },
  ],
  memory: [
    { name: "process.name", description: "Process name" },
    { name: "process.pid", description: "Process ID" },
    { name: "process.command_line", description: "Process command line" },
    { name: "dst_endpoint.ip", description: "Remote IP address" },
    { name: "module", description: "Loaded module / plugin" },
  ],
  logfile: [
    { name: "file.name", description: "File name" },
    { name: "file.path", description: "File path" },
    { name: "unmapped.operation", description: "$LogFile operation" },
  ],
};

/**
 * Parse comma-separated index names following `FROM` in an ES|QL query.
 * Stops before the first pipe (`|`) or `METADATA` keyword.
 */
export function extractEsqlFromIndices(query: string): string[] {
  const match = query.match(/(?:^|\s)from\s+([^|\r\n]+)/i);
  if (!match) return [];
  const rawClause = match[1].replace(/\bmetadata\b.*$/i, "").trim();
  if (!rawClause) return [];
  return rawClause
    .split(",")
    .map((part) => part.trim().replace(/^[`"']+|[`"']+$/g, ""))
    .filter(Boolean);
}

/**
 * Determine what kind of ES|QL autocomplete suggestion fits the text before the caret.
 */
export function getEsqlCompletionContext(
  text: string,
  cursorPos: number,
  forceOpen = false
): EsqlCompletionContext | null {
  const safeCursor = Math.max(0, Math.min(cursorPos, text.length));
  const before = text.slice(0, safeCursor);

  // 1. Value after case_name == ...
  const caseMatch = before.match(/case_name\s*==\s*("?)([^"|]*)$/i);
  if (caseMatch) {
    const token = `${caseMatch[1]}${caseMatch[2]}`;
    return {
      kind: "case_value",
      prefix: caseMatch[2],
      replaceStart: safeCursor - token.length,
      replaceEnd: safeCursor,
    };
  }

  // 2. Value after system_name == ...
  const hostMatch = before.match(/system_name\s*==\s*("?)([^"|]*)$/i);
  if (hostMatch) {
    const token = `${hostMatch[1]}${hostMatch[2]}`;
    return {
      kind: "host_value",
      prefix: hostMatch[2],
      replaceStart: safeCursor - token.length,
      replaceEnd: safeCursor,
    };
  }

  // 3. Index token after FROM or FROM a,
  const fromMatch = before.match(/(?:^|\s)from\s+(?:[\w*.,-]+\s*,\s*)*([\w*.-]*)$/i);
  if (fromMatch) {
    const prefix = fromMatch[1] ?? "";
    return {
      kind: "index",
      prefix,
      replaceStart: safeCursor - prefix.length,
      replaceEnd: safeCursor,
    };
  }

  // 4. Pipe command after |
  const cmdMatch = before.match(/\|\s*([a-zA-Z_]*)$/);
  if (cmdMatch) {
    const prefix = cmdMatch[1] ?? "";
    return {
      kind: "command",
      prefix,
      replaceStart: safeCursor - prefix.length,
      replaceEnd: safeCursor,
    };
  }

  // 5. Field token after WHERE / AND / OR / SORT / KEEP / DROP / BY
  const fieldMatch = before.match(
    /(?:^|[\s|,])(?:where|and|or|sort|keep|drop|by)\s+([@a-zA-Z0-9_.-]*)$/i
  );
  if (fieldMatch) {
    const prefix = fieldMatch[1] ?? "";
    return {
      kind: "field",
      prefix,
      replaceStart: safeCursor - prefix.length,
      replaceEnd: safeCursor,
    };
  }

  // 6. Manual Ctrl+Space starter queries when empty or at start
  if (forceOpen && before.trim().length === 0) {
    return {
      kind: "starter",
      prefix: "",
      replaceStart: 0,
      replaceEnd: text.length,
    };
  }

  return null;
}

export function buildEsqlStarterQueries(
  availableArtifacts: string[],
  artifactCounts: Record<string, number>,
  caseName: string | null | undefined,
  pageSize: number
): EsqlSuggestion[] {
  const sorted = [...availableArtifacts].sort(
    (a, b) => (artifactCounts[b] ?? 0) - (artifactCounts[a] ?? 0)
  );
  const topIndex = sorted[0] || "evtx";
  const picks = [topIndex];
  if (sorted.includes("evtx") && topIndex !== "evtx") {
    picks.push("evtx");
  } else if (sorted.includes("mft") && topIndex !== "mft") {
    picks.push("mft");
  }

  const whereClause = caseName ? ` | WHERE case_name == "${caseName}"` : "";
  return picks.map((idx) => {
    const info = getArtifactInfo(idx);
    const query = `FROM ${idx}${whereClause} | SORT @timestamp DESC | LIMIT ${pageSize}`;
    return {
      id: `starter-${idx}`,
      label: info.name,
      insertText: query,
      description: `Recent ${info.name} events`,
      group: "Starter queries",
      artifactIndex: idx,
      badge: artifactCounts[idx] != null ? artifactCounts[idx].toLocaleString() : undefined,
      kind: "starter",
    };
  });
}

function matchesIndexPrefix(idx: string, prefixLower: string): boolean {
  if (!prefixLower) return true;
  if (idx.toLowerCase().includes(prefixLower)) return true;
  const friendly = getArtifactInfo(idx).name.toLowerCase();
  return friendly.includes(prefixLower);
}

/**
 * Build grouped, filtered autocomplete suggestions for the detected ES|QL context.
 */
export function buildEsqlSuggestions(options: EsqlSuggestionOptions): EsqlSuggestion[] {
  const {
    context,
    queryText,
    availableArtifacts,
    artifactCounts,
    availableHosts,
    caseName,
    pageSize,
    limit = 20,
  } = options;
  const prefixLower = context.prefix.toLowerCase();

  if (context.kind === "starter") {
    return buildEsqlStarterQueries(availableArtifacts, artifactCounts, caseName, pageSize);
  }

  if (context.kind === "index") {
    const suggestions: EsqlSuggestion[] = [];
    const seen = new Set<string>();

    const workspaceSorted = [...availableArtifacts].sort(
      (a, b) => (artifactCounts[b] ?? 0) - (artifactCounts[a] ?? 0)
    );

    for (const idx of workspaceSorted) {
      if (seen.has(idx) || !matchesIndexPrefix(idx, prefixLower)) continue;
      seen.add(idx);
      const info = getArtifactInfo(idx);
      const count = artifactCounts[idx];
      suggestions.push({
        id: `idx-ws-${idx}`,
        label: info.name,
        insertText: idx,
        group: "Available in this workspace",
        artifactIndex: idx,
        badge: count != null ? count.toLocaleString() : undefined,
        kind: "index",
      });
    }

    if (!prefixLower || "*".startsWith(prefixLower)) {
      suggestions.push({
        id: "idx-all",
        label: "All artifact indexes",
        insertText: "*",
        description: "Query across all available indexes",
        group: "All indexes",
        kind: "index",
      });
    }

    for (const idx of KNOWN_ESQL_INDICES) {
      if (seen.has(idx) || !matchesIndexPrefix(idx, prefixLower)) continue;
      seen.add(idx);
      const info = getArtifactInfo(idx);
      suggestions.push({
        id: `idx-other-${idx}`,
        label: info.name,
        insertText: idx,
        group: "Other artifact indexes",
        artifactIndex: idx,
        kind: "index",
      });
    }

    return suggestions.slice(0, limit);
  }

  if (context.kind === "command") {
    return ESQL_COMMANDS.filter((cmd) =>
      cmd.name.toLowerCase().startsWith(prefixLower)
    )
      .slice(0, limit)
      .map((cmd) => ({
        id: `cmd-${cmd.name}`,
        label: cmd.name,
        insertText: cmd.name,
        description: cmd.description,
        group: "ES|QL commands",
        kind: "command",
      }));
  }

  if (context.kind === "case_value") {
    if (!caseName) return [];
    if (prefixLower && !caseName.toLowerCase().includes(prefixLower)) return [];
    return [
      {
        id: `case-${caseName}`,
        label: caseName,
        insertText: `"${caseName}"`,
        description: "Current workspace case_name",
        group: "Current case",
        kind: "case_value",
      },
    ];
  }

  if (context.kind === "host_value") {
    return availableHosts
      .filter((h) => !prefixLower || h.name.toLowerCase().includes(prefixLower))
      .slice(0, limit)
      .map((h) => ({
        id: `host-${h.name}`,
        label: h.name,
        insertText: `"${h.name}"`,
        description: "Filter to this host",
        group: "Hosts in this workspace",
        badge: h.count.toLocaleString(),
        kind: "host_value",
      }));
  }

  if (context.kind === "field") {
    const seen = new Set<string>();
    const results: EsqlSuggestion[] = [];

    const pushField = (field: EsqlFieldDef, group: string, artifactIndex?: string) => {
      if (seen.has(field.name)) return;
      if (prefixLower && !field.name.toLowerCase().includes(prefixLower)) return;
      seen.add(field.name);
      results.push({
        id: `field-${field.name}`,
        label: field.name,
        insertText: field.name,
        description: field.description,
        group,
        artifactIndex,
        kind: "field",
      });
    };

    for (const f of COMMON_FIELDS) {
      pushField(f, "Common fields");
    }

    const fromIndices = extractEsqlFromIndices(queryText);
    for (const rawIdx of fromIndices) {
      if (rawIdx === "*") continue;
      const canonical = resolveArtifactIndexForDetails(rawIdx);
      const specific = ARTIFACT_FIELDS[canonical];
      if (!specific) continue;
      const info = getArtifactInfo(canonical);
      for (const f of specific) {
        pushField(f, `${info.name} fields`, canonical);
      }
    }

    return results.slice(0, limit);
  }

  return [];
}
