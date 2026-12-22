import type { Citation } from "@/forensics-ai/lib/investigation-assistant-api";
import type {
  CaseIdentityRef,
  InvestigationCase,
  InvestigationCaseIoc,
} from "@/lib/investigation-cases-api";
import type { OrganizationSystem } from "@/types/OrganizationDetail";

export type CaseSummaryEntityKind = "system" | "identity" | "account" | "ioc";

export type CaseSummaryEntity = {
  kind: CaseSummaryEntityKind;
  /** Display label on the badge. */
  label: string;
  /** Strings to match in prose (longest-first when building the regex). */
  matchTerms: string[];
  systemId?: number;
  identityId?: number;
  sid?: string | null;
  hostname?: string;
  os?: string;
  status?: string;
  ipAddress?: string;
  domain?: string;
  iocType?: string;
  iocValue?: string;
};

export type CaseSummaryEntityHit =
  | { kind: "virustotal"; sha256: string; isMarker: boolean; raw: string }
  | { kind: "marker"; entity: CaseSummaryEntity; raw: string }
  | { kind: "match"; entity: CaseSummaryEntity; raw: string };

function uniqTerms(terms: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const t of terms) {
    const trimmed = t.trim();
    if (!trimmed || trimmed.length < 2) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

/** Plain + defanged variants so prose like `host[.]tld` still matches. */
export function matchTermVariants(value: string): string[] {
  const plain = value.replace(/\[\.\]/g, ".");
  const defangedAll = plain.replace(/\./g, "[.]");
  // Backend titles often defang only the last '.' (e.g. 192.168.1[.]10).
  let defangedLast = plain;
  if (plain.includes(".") && !plain.includes("[.]")) {
    const idx = plain.lastIndexOf(".");
    defangedLast = `${plain.slice(0, idx)}[.]${plain.slice(idx + 1)}`;
  }
  return uniqTerms([value, plain, defangedAll, defangedLast]);
}

function systemDisplayName(system: OrganizationSystem): string {
  if (system.system_info_extracted && system.hostname) {
    return system.hostname;
  }
  return system.hostname || system.name;
}

function buildSystemEntity(system: OrganizationSystem): CaseSummaryEntity {
  const label = systemDisplayName(system);
  const terms = uniqTerms([
    ...matchTermVariants(label),
    ...matchTermVariants(system.name),
    ...(system.hostname ? matchTermVariants(system.hostname) : []),
    ...(system.ip_address ? matchTermVariants(system.ip_address) : []),
    ...((system.ip_addresses || []).flatMap((ip) => matchTermVariants(ip))),
  ]);
  return {
    kind: "system",
    label,
    matchTerms: terms,
    systemId: system.id,
    hostname: system.hostname || system.name,
    os: system.os_display_name || system.os,
    status: system.status,
    ipAddress: system.ip_address || system.ip_addresses?.[0],
    domain: system.domain,
  };
}

function buildIdentityEntity(ref: CaseIdentityRef): CaseSummaryEntity {
  const label = (ref.label || `Identity ${ref.identity_id}`).trim();
  const leaf = label.includes("\\") ? label.split("\\").pop() || label : label;
  return {
    kind: "identity",
    label,
    matchTerms: uniqTerms([
      ...matchTermVariants(label),
      ...matchTermVariants(leaf),
    ]),
    identityId: ref.identity_id,
    sid: ref.sid,
  };
}

function buildAccountEntity(username: string, identityId?: number): CaseSummaryEntity {
  const label = username.trim();
  const leaf = label.includes("\\") ? label.split("\\").pop() || label : label;
  return {
    kind: identityId != null ? "identity" : "account",
    label,
    matchTerms: uniqTerms([
      ...matchTermVariants(label),
      ...matchTermVariants(leaf),
    ]),
    identityId,
  };
}

function buildIocEntity(ioc: InvestigationCaseIoc): CaseSummaryEntity | null {
  const kind = (ioc.ioc_type || "").toLowerCase();
  if (!["ip", "url", "hostname", "domain"].includes(kind)) return null;
  const value = (ioc.value || "").trim();
  if (!value) return null;
  return {
    kind: "ioc",
    label: ioc.label || value,
    matchTerms: matchTermVariants(value),
    iocType: kind,
    iocValue: value,
  };
}

function normalizeHostKey(value: string): string {
  return value.replace(/\[\.\]/g, ".").trim().toLowerCase();
}

function systemNameKeys(system: OrganizationSystem): string[] {
  return uniqTerms([
    system.name,
    system.hostname || "",
    ...((system.hostname_history || []).map((h) => h.hostname)),
    ...((system.ip_addresses || [])),
    system.ip_address || "",
  ]).map(normalizeHostKey);
}

function findOrgSystem(
  systems: OrganizationSystem[],
  host: string
): OrganizationSystem | undefined {
  const key = normalizeHostKey(host);
  if (!key) return undefined;
  return systems.find((s) => systemNameKeys(s).includes(key));
}

/**
 * Build entities we can badge in case summary prose, preferring systems/identities
 * that resolve to sidebars. Only case-related hosts (not the full org inventory).
 */
export function buildCaseSummaryEntities(
  caseRow: InvestigationCase,
  systems: OrganizationSystem[] = []
): CaseSummaryEntity[] {
  const entities: CaseSummaryEntity[] = [];
  const seenKeys = new Set<string>();

  const remember = (entity: CaseSummaryEntity) => {
    const key =
      entity.kind === "system" && entity.systemId != null
        ? `system:${entity.systemId}`
        : entity.kind === "identity" && entity.identityId != null
          ? `identity:${entity.identityId}`
          : `${entity.kind}:${entity.label.toLowerCase()}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    entities.push(entity);
  };

  const rememberHost = (host: string, citation?: Citation) => {
    const value = host.trim();
    if (!value) return;
    const sys = findOrgSystem(systems, value);
    if (sys) {
      remember(buildSystemEntity(sys));
      return;
    }
    if (citation?.type === "system" && citation.id && /^\d+$/.test(citation.id)) {
      remember({
        kind: "system",
        label: value,
        matchTerms: matchTermVariants(value),
        systemId: Number(citation.id),
        hostname: value,
        os: citation.os_display_name,
        status: citation.status,
        domain: citation.domain,
      });
      return;
    }
    remember({
      kind: "ioc",
      label: value,
      matchTerms: matchTermVariants(value),
      iocType: "hostname",
      iocValue: value,
      hostname: value,
    });
  };

  for (const ref of caseRow.identity_refs || []) {
    remember(buildIdentityEntity(ref));
  }

  for (const ioc of caseRow.iocs || []) {
    const kind = (ioc.ioc_type || "").toLowerCase();
    if (kind === "username" || kind === "user") {
      const label = (ioc.value || "").trim();
      if (!label) continue;
      const linked = (caseRow.identity_refs || []).find((r) => {
        const refLabel = (r.label || "").toLowerCase();
        const leaf = refLabel.includes("\\")
          ? refLabel.split("\\").pop()
          : refLabel;
        const iocLeaf = label.includes("\\")
          ? label.split("\\").pop()?.toLowerCase()
          : label.toLowerCase();
        return (
          refLabel === label.toLowerCase() ||
          leaf === label.toLowerCase() ||
          leaf === iocLeaf
        );
      });
      remember(buildAccountEntity(label, linked?.identity_id));
      continue;
    }
    if (kind === "hostname" || kind === "domain" || kind === "ip") {
      rememberHost(ioc.value || "");
      continue;
    }
    const iocEntity = buildIocEntity(ioc);
    if (iocEntity) remember(iocEntity);
  }

  for (const c of caseRow.evidence_citations || []) {
    rememberHost(c.hostname || c.system_name || "", c);
  }

  // Title often carries the primary host (“… on WS-01”).
  const titleHost = (caseRow.title || "").match(
    /\bon\s+([A-Za-z0-9][A-Za-z0-9._\[\]-]{1,80})/i
  );
  if (titleHost?.[1]) {
    rememberHost(titleHost[1]);
  }

  // Resolve hosts/accounts already marked in stored MDR prose.
  // Allow defanged `[.]` inside marker values (do not treat that `]` as closer).
  const summary = caseRow.summary || "";
  for (const m of summary.matchAll(/\[host:((?:\[\.\]|[^\]])+)\]/gi)) {
    rememberHost(m[1] || "");
  }
  for (const m of summary.matchAll(/\[identity:(\d+):((?:\[\.\]|[^\]])+)\]/gi)) {
    const identityId = Number(m[1]);
    const label = (m[2] || "").trim();
    if (!Number.isFinite(identityId) || !label) continue;
    remember({
      kind: "identity",
      label,
      matchTerms: matchTermVariants(label),
      identityId,
    });
  }
  for (const m of summary.matchAll(/\[account:((?:\[\.\]|[^\]])+)\]/gi)) {
    const label = (m[1] || "").trim();
    if (!label) continue;
    const linked = (caseRow.identity_refs || []).find((r) => {
      const refLabel = (r.label || "").toLowerCase();
      const leaf = refLabel.includes("\\") ? refLabel.split("\\").pop() : refLabel;
      return (
        refLabel === label.toLowerCase() ||
        leaf === label.toLowerCase() ||
        leaf === label.split("\\").pop()?.toLowerCase()
      );
    });
    remember(buildAccountEntity(label, linked?.identity_id));
  }

  return entities;
}

export function citationSystemPreview(citation: Citation): Partial<CaseSummaryEntity> {
  return {
    hostname: citation.hostname || citation.system_name,
    os: citation.os_display_name,
    status: citation.status,
    domain: citation.domain,
  };
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Host/account/identity values may include defanged dots (`10.0.0[.]1`); the
// closer `]` must not be the one inside `[.]`.
const MARKER_RE =
  /\[virustotal:([a-fA-F0-9]{64})\]|\[host:((?:\[\.\]|[^\]])+)\]|\[identity:(\d+):((?:\[\.\]|[^\]])+)\]|\[account:((?:\[\.\]|[^\]])+)\]|(?:https?|hxxps?):\/\/(?:www\.)?virustotal(?:\[\.\]|\.)com\/gui\/file\/([a-fA-F0-9]{64})(?:\/[^\s]*)?/gi;

function resolveMarkerEntity(
  match: RegExpExecArray,
  entities: CaseSummaryEntity[]
): CaseSummaryEntityHit | null {
  if (match[1] || match[6]) {
    const sha = (match[1] || match[6] || "").toLowerCase();
    return {
      kind: "virustotal",
      sha256: sha,
      isMarker: Boolean(match[1]),
      raw: match[0],
    };
  }
  if (match[2]) {
    const host = match[2].trim();
    const found =
      entities.find(
        (e) =>
          e.kind === "system" &&
          e.matchTerms.some((t) => t.toLowerCase() === host.toLowerCase())
      ) ||
      ({
        kind: "ioc" as const,
        label: host,
        matchTerms: matchTermVariants(host),
        iocType: "hostname",
        iocValue: host,
        hostname: host,
      } satisfies CaseSummaryEntity);
    return { kind: "marker", entity: found, raw: match[0] };
  }
  if (match[3] && match[4]) {
    const identityId = Number(match[3]);
    const label = match[4].trim();
    const found =
      entities.find((e) => e.identityId === identityId) ||
      ({
        kind: "identity" as const,
        label,
        matchTerms: matchTermVariants(label),
        identityId,
      } satisfies CaseSummaryEntity);
    return { kind: "marker", entity: found, raw: match[0] };
  }
  if (match[5]) {
    const label = match[5].trim();
    const found =
      entities.find(
        (e) =>
          (e.kind === "identity" || e.kind === "account") &&
          e.matchTerms.some((t) => t.toLowerCase() === label.toLowerCase())
      ) ||
      ({
        kind: "account" as const,
        label,
        matchTerms: matchTermVariants(label),
      } satisfies CaseSummaryEntity);
    return { kind: "marker", entity: found, raw: match[0] };
  }
  return null;
}

type TextSpan = { start: number; end: number; hit: CaseSummaryEntityHit };

/**
 * Find marker + dictionary matches in prose. Longer dictionary terms win;
 * overlapping later matches are skipped.
 */
export function findCaseSummaryEntitySpans(
  text: string,
  entities: CaseSummaryEntity[]
): TextSpan[] {
  const spans: TextSpan[] = [];
  const re = new RegExp(MARKER_RE.source, "gi");
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const hit = resolveMarkerEntity(m, entities);
    if (!hit) continue;
    spans.push({ start: m.index, end: m.index + m[0].length, hit });
  }

  const terms: { term: string; entity: CaseSummaryEntity }[] = [];
  for (const entity of entities) {
    for (const term of entity.matchTerms) {
      if (term.length < 3 && entity.kind !== "identity" && entity.kind !== "account") {
        continue;
      }
      // Avoid badge-noise on very common short words unless tied to identity.
      if (term.length < 4 && !term.includes("\\") && !term.includes(".")) {
        if (entity.kind !== "identity" && entity.kind !== "account") continue;
      }
      terms.push({ term, entity });
    }
  }
  terms.sort((a, b) => b.term.length - a.term.length);

  const occupied = (start: number, end: number) =>
    spans.some((s) => start < s.end && end > s.start);

  for (const { term, entity } of terms) {
    const termRe = new RegExp(escapeRegExp(term), "gi");
    let tm: RegExpExecArray | null;
    while ((tm = termRe.exec(text)) !== null) {
      const start = tm.index;
      const end = start + tm[0].length;
      if (occupied(start, end)) continue;
      // Prefer word-ish boundaries for alphanumeric tokens.
      const before = start > 0 ? text[start - 1] : "";
      const after = end < text.length ? text[end] : "";
      const wordish = /^[A-Za-z0-9]$/;
      if (wordish.test(before) || wordish.test(after)) continue;
      spans.push({
        start,
        end,
        hit: { kind: "match", entity, raw: tm[0] },
      });
    }
  }

  spans.sort((a, b) => a.start - b.start || b.end - a.start - (a.end - a.start));
  // Drop overlaps after sort (keep earlier / longer-first from how we added).
  const kept: TextSpan[] = [];
  for (const span of spans) {
    if (kept.some((s) => span.start < s.end && span.end > s.start)) continue;
    kept.push(span);
  }
  return kept.sort((a, b) => a.start - b.start);
}

export function entityIsClickable(entity: CaseSummaryEntity): boolean {
  return (
    (entity.kind === "system" && entity.systemId != null) ||
    ((entity.kind === "identity" || entity.kind === "account") &&
      entity.identityId != null)
  );
}
