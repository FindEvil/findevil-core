import {
  ARTIFACT_FILTERABLE_FIELDS,
  buildDetailFieldKindsFromArtifactRegistry,
} from './artifact-filterable-fields';

export type HostnameFilterOp =
  | 'eq'
  | 'ne'
  | 'contains'
  | 'not_contains'
  | 'regex';

/** Detail-column field filter: ES field + same operators as hostname. */
export interface FieldFilterRule {
  id: string;
  field: string;
  op: HostnameFilterOp;
  value: string;
}

/** Classic Host identity field — a Field filter, not a separate rule kind. */
export const HOSTNAME_ES_FIELD = 'system_name';

export const FIELD_FILTER_OPS: ReadonlyArray<{
  op: HostnameFilterOp;
  abbrev: string;
  label: string;
}> = [
  { op: 'eq', abbrev: '=', label: 'Equals' },
  { op: 'ne', abbrev: '≠', label: 'Not equals' },
  { op: 'contains', abbrev: '⊃', label: 'Contains' },
  { op: 'not_contains', abbrev: '⊅', label: 'Not contains' },
  { op: 'regex', abbrev: '~', label: 'Regex' },
];

export function hostnameFilterOpAbbrev(op: HostnameFilterOp): string {
  return FIELD_FILTER_OPS.find((o) => o.op === op)?.abbrev ?? op;
}

export function hostnameFilterOpLabel(op: HostnameFilterOp): string {
  return FIELD_FILTER_OPS.find((o) => o.op === op)?.label ?? op;
}

export type DetailFieldKind = 'string' | 'boolean' | 'number';

/**
 * ES field → how to build query clauses. Unknown fields default to string behavior.
 * Artifact registry fields are merged first; add ad-hoc fields for indices not yet in the registry.
 */
export const DETAIL_FIELD_KINDS: Record<string, DetailFieldKind> = {
  ...buildDetailFieldKindsFromArtifactRegistry(),
};

function createRuleId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `ff-${Date.now()}-${Math.random().toString(36).slice(2, 11)}`;
}

export function createFieldFilterRule(
  field: string,
  op: HostnameFilterOp,
  value: string
): FieldFilterRule {
  return { id: createRuleId(), field, op, value: value.trim() };
}

export function isHostnameFilterOp(x: string): x is HostnameFilterOp {
  return (
    x === 'eq' ||
    x === 'ne' ||
    x === 'contains' ||
    x === 'not_contains' ||
    x === 'regex'
  );
}

/**
 * `searchParams.get` already URL-decodes once. Older UI code also ran
 * `encodeURIComponent` before `URLSearchParams.set`, so copied links can be
 * double-encoded (`%255B…`). Peel extra layers until we see JSON `[…]`.
 */
export function decodeFieldFilterParam(raw: string): string {
  let s = raw.trim();
  for (let i = 0; i < 3 && !s.startsWith('[') && /%[0-9A-Fa-f]{2}/.test(s); i++) {
    try {
      const next = decodeURIComponent(s);
      if (next === s) break;
      s = next;
    } catch {
      break;
    }
  }
  return s;
}

/** URL `df`: JSON array `[{ f, op, v }]`. Pass plain JSON into URLSearchParams (it encodes). */
export function parseFieldFilterRulesParam(df: string | null): FieldFilterRule[] {
  if (!df?.trim()) return [];
  const trimmed = decodeFieldFilterParam(df);
  if (!trimmed.startsWith('[')) return [];
  try {
    const parsed = JSON.parse(trimmed) as { f: string; op: string; v: string }[];
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map((r, i) => ({
        id: `df-${i}-${r.f}-${r.op}-${String(r.v)}`,
        field: String(r.f ?? '').trim(),
        op: r.op as HostnameFilterOp,
        value: String(r.v ?? '').trim(),
      }))
      .filter(
        (r) =>
          r.field.length > 0 &&
          r.value.length > 0 &&
          isHostnameFilterOp(r.op)
      );
  } catch {
    return [];
  }
}

export function serializeFieldFilterRules(rules: FieldFilterRule[]): string | null {
  if (rules.length === 0) return null;
  const payload = rules.map(({ field, op, value }) => ({ f: field, op, v: value }));
  // Do not encodeURIComponent here — updateUrl uses URLSearchParams.set which encodes.
  return JSON.stringify(payload);
}

/** Legacy hostname rule from URL `hs` (before Host filters were Field filters). */
export interface HostnameFilterRule {
  id: string;
  op: HostnameFilterOp;
  value: string;
}

/** Legacy URL `hs`: comma-separated `+host` / `-host` (encodeURIComponent). */
function parseLegacyIncludeExclude(hs: string): {
  include: string[];
  exclude: string[];
} {
  const include: string[] = [];
  const exclude: string[] = [];
  for (const token of hs.split(',')) {
    const t = token.trim();
    if (!t) continue;
    const sign = t[0];
    const encoded = t.slice(1);
    if (!encoded || (sign !== '+' && sign !== '-')) continue;
    try {
      const value = decodeURIComponent(encoded);
      if (!value) continue;
      if (sign === '+') {
        if (!include.includes(value)) include.push(value);
        const ex = exclude.indexOf(value);
        if (ex !== -1) exclude.splice(ex, 1);
      } else {
        if (!exclude.includes(value)) exclude.push(value);
        const inc = include.indexOf(value);
        if (inc !== -1) include.splice(inc, 1);
      }
    } catch {
      // skip malformed token
    }
  }
  return { include, exclude };
}

/** URL `hs`: JSON array `[{ op, v }]`, or legacy +/- tokens. */
export function parseHostnameRulesParam(hs: string | null): HostnameFilterRule[] {
  if (!hs?.trim()) return [];
  const trimmed = decodeFieldFilterParam(hs.trim());
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as { op: string; v: string }[];
      if (!Array.isArray(parsed)) return [];
      return parsed
        .map((r, i) => ({
          id: `r-${i}-${r.op}-${String(r.v)}`,
          op: r.op as HostnameFilterOp,
          value: String(r.v ?? '').trim(),
        }))
        .filter((r) => r.value.length > 0 && isHostnameFilterOp(r.op));
    } catch {
      return [];
    }
  }
  const legacy = parseLegacyIncludeExclude(hs.trim());
  const out: HostnameFilterRule[] = [];
  let i = 0;
  for (const h of legacy.include) {
    out.push({ id: `legacy-inc-${i++}`, op: 'eq', value: h });
  }
  for (const h of legacy.exclude) {
    out.push({ id: `legacy-exc-${i++}`, op: 'ne', value: h });
  }
  return out;
}

export function hostnameRulesToFieldFilters(
  rules: HostnameFilterRule[]
): FieldFilterRule[] {
  return rules.map((r) => ({
    id: `hs-${r.id}`,
    field: HOSTNAME_ES_FIELD,
    op: r.op,
    value: r.value,
  }));
}

export interface FilterableFieldOption {
  esField: string;
  label: string;
  kind: DetailFieldKind;
}

export function fieldFilterKind(field: string): DetailFieldKind {
  const canonical = canonicalDetailField(field.trim());
  if (canonical === HOSTNAME_ES_FIELD) return 'string';
  return DETAIL_FIELD_KINDS[canonical] ?? 'string';
}

/** Keep the value when the field kind is unchanged; otherwise clear it. */
export function valueAfterFieldChange(
  prevField: string,
  nextField: string,
  value: string
): string {
  if (!nextField.trim()) return value;
  const prevKind = prevField.trim() ? fieldFilterKind(prevField) : 'string';
  if (prevKind === fieldFilterKind(nextField)) return value;
  return '';
}

export function fieldFilterIdentity(
  rule: Pick<FieldFilterRule, 'field' | 'op' | 'value'>
): string {
  return `${canonicalDetailField(rule.field)}\0${rule.op}\0${rule.value.trim()}`;
}

export function dedupeFieldFilters(rules: FieldFilterRule[]): FieldFilterRule[] {
  const seen = new Set<string>();
  const out: FieldFilterRule[] = [];
  for (const r of rules) {
    const key = fieldFilterIdentity(r);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(r);
  }
  return out;
}

export function mergeUrlFieldFilters(
  df: string | null,
  hs: string | null
): FieldFilterRule[] {
  return dedupeFieldFilters([
    ...parseFieldFilterRulesParam(df),
    ...hostnameRulesToFieldFilters(parseHostnameRulesParam(hs)),
  ]);
}

export function appendFieldFilter(
  rules: FieldFilterRule[],
  field: string,
  op: HostnameFilterOp,
  value: string
): FieldFilterRule[] {
  const f = field.trim();
  const v = value.trim();
  if (!f || !v || !isHostnameFilterOp(op)) return rules;
  const identity = fieldFilterIdentity({ field: f, op, value: v });
  if (rules.some((r) => fieldFilterIdentity(r) === identity)) return rules;
  return [...rules, createFieldFilterRule(f, op, v)];
}

export function replaceFieldFilter(
  rules: FieldFilterRule[],
  id: string,
  patch: { field: string; op: HostnameFilterOp; value: string }
): FieldFilterRule[] {
  const f = patch.field.trim();
  const v = patch.value.trim();
  if (!f || !v || !isHostnameFilterOp(patch.op)) return rules;
  const idx = rules.findIndex((r) => r.id === id);
  if (idx === -1) return rules;
  const next = [...rules];
  next[idx] = { ...next[idx], field: f, op: patch.op, value: v };
  return dedupeFieldFilters(next);
}

export function listFilterableFieldOptions(
  extraFields: string[] = []
): FilterableFieldOption[] {
  const byField = new Map<string, FilterableFieldOption>();
  byField.set(HOSTNAME_ES_FIELD, {
    esField: HOSTNAME_ES_FIELD,
    label: HOSTNAME_ES_FIELD,
    kind: 'string',
  });
  for (const defs of Object.values(ARTIFACT_FILTERABLE_FIELDS)) {
    for (const d of defs) {
      const esField = canonicalDetailField(d.esField);
      if (byField.has(esField)) continue;
      byField.set(esField, {
        esField,
        label: d.chipLabel || esField,
        kind: d.esKind,
      });
    }
  }
  for (const raw of extraFields) {
    const esField = canonicalDetailField(raw.trim());
    if (!esField || byField.has(esField)) continue;
    byField.set(esField, {
      esField,
      label: esField,
      kind: fieldFilterKind(esField),
    });
  }
  const rest = Array.from(byField.values())
    .filter((o) => o.esField !== HOSTNAME_ES_FIELD)
    .sort((a, b) => a.label.localeCompare(b.label));
  const host = byField.get(HOSTNAME_ES_FIELD);
  return host ? [host, ...rest] : rest;
}

/** Map legacy EVTX `df` field names to canonical ES fields (metadata.*). */
export function canonicalDetailField(field: string): string {
  if (field === 'unmapped.event_id') return 'metadata.event_code';
  if (field === 'unmapped.channel') return 'metadata.log_name';
  return field;
}

/** EVTX Event ID: match OCSF `metadata.event_code` (string) or legacy `unmapped.event_id` (number). */
export function evtxEventCodeRulesToClauses(
  rules: Array<{ op: HostnameFilterOp; value: string }>
): { must: object[]; must_not: object[] } {
  const must: object[] = [];
  const must_not: object[] = [];
  for (const { op, value } of rules) {
    const v = value.trim();
    if (!v) continue;
    const num = Number(v);
    const hasNum = Number.isFinite(num);

    const buildEqShould = (): object[] => {
      const should: object[] = [{ term: { 'metadata.event_code': v } }];
      if (hasNum) {
        should.push({ term: { 'unmapped.event_id': num } });
        if (String(num) !== v) {
          should.push({ term: { 'metadata.event_code': String(num) } });
        }
      }
      return should;
    };

    const boolAny = (should: object[]) => ({
      bool: { should, minimum_should_match: 1 },
    });

    switch (op) {
      case 'eq':
      case 'contains':
      case 'regex':
        if (op === 'eq') {
          must.push(boolAny(buildEqShould()));
        } else if (op === 'contains') {
          const escaped = escapeElasticsearchWildcard(v);
          must.push(
            boolAny([
              {
                wildcard: {
                  'metadata.event_code': {
                    value: `*${escaped}*`,
                    case_insensitive: true,
                  },
                },
              },
              ...(hasNum ? [{ term: { 'unmapped.event_id': num } }] : []),
            ])
          );
        } else {
          must.push(
            boolAny([
              {
                regexp: {
                  'metadata.event_code': { value: v, case_insensitive: true },
                },
              },
            ])
          );
        }
        break;
      case 'ne':
      case 'not_contains':
        if (op === 'ne') {
          must_not.push(boolAny(buildEqShould()));
        } else {
          const escaped = escapeElasticsearchWildcard(v);
          must_not.push(
            boolAny([
              {
                wildcard: {
                  'metadata.event_code': {
                    value: `*${escaped}*`,
                    case_insensitive: true,
                  },
                },
              },
              ...(hasNum ? [{ term: { 'unmapped.event_id': num } }] : []),
            ])
          );
        }
        break;
      default:
        break;
    }
  }
  return { must, must_not };
}

/** EVTX channel / log: `metadata.log_name` or legacy `unmapped.channel`. */
export function evtxLogNameRulesToClauses(
  rules: Array<{ op: HostnameFilterOp; value: string }>
): { must: object[]; must_not: object[] } {
  const must: object[] = [];
  const must_not: object[] = [];
  for (const { op, value } of rules) {
    const v = value.trim();
    if (!v) continue;
    const shouldTerms = (): object[] => [
      { term: { 'metadata.log_name': v } },
      { term: { 'unmapped.channel': v } },
    ];
    const boolAny = (should: object[]) => ({
      bool: { should, minimum_should_match: 1 },
    });
    switch (op) {
      case 'eq':
        must.push(boolAny(shouldTerms()));
        break;
      case 'ne':
        must_not.push(boolAny(shouldTerms()));
        break;
      case 'contains': {
        const escaped = escapeElasticsearchWildcard(v);
        const pattern = `*${escaped}*`;
        must.push(
          boolAny([
            {
              wildcard: {
                'metadata.log_name': { value: pattern, case_insensitive: true },
              },
            },
            {
              wildcard: {
                'unmapped.channel': { value: pattern, case_insensitive: true },
              },
            },
          ])
        );
        break;
      }
      case 'not_contains': {
        const escaped = escapeElasticsearchWildcard(v);
        const pattern = `*${escaped}*`;
        must_not.push(
          boolAny([
            {
              wildcard: {
                'metadata.log_name': { value: pattern, case_insensitive: true },
              },
            },
            {
              wildcard: {
                'unmapped.channel': { value: pattern, case_insensitive: true },
              },
            },
          ])
        );
        break;
      }
      case 'regex':
        must.push(
          boolAny([
            {
              regexp: {
                'metadata.log_name': { value: v, case_insensitive: true },
              },
            },
            {
              regexp: {
                'unmapped.channel': { value: v, case_insensitive: true },
              },
            },
          ])
        );
        break;
      default:
        break;
    }
  }
  return { must, must_not };
}

/** Escape `*` and `?` for Elasticsearch wildcard queries. */
export function escapeElasticsearchWildcard(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/[*?]/g, '\\$&');
}

/** Build term / wildcard / regexp clauses for a keyword/text field (same as hostname on `system_name`). */
export function stringFieldRulesToClauses(
  esField: string,
  rules: Array<{ op: HostnameFilterOp; value: string }>
): { must: object[]; must_not: object[] } {
  const must: object[] = [];
  const must_not: object[] = [];
  for (const { op, value } of rules) {
    const v = value.trim();
    if (!v) continue;
    const termPayload = { term: { [esField]: v } };
    switch (op) {
      case 'eq':
        must.push(termPayload);
        break;
      case 'ne':
        must_not.push(termPayload);
        break;
      case 'contains': {
        const escaped = escapeElasticsearchWildcard(v);
        must.push({
          wildcard: {
            [esField]: { value: `*${escaped}*`, case_insensitive: true },
          },
        });
        break;
      }
      case 'not_contains': {
        const escaped = escapeElasticsearchWildcard(v);
        must_not.push({
          wildcard: {
            [esField]: { value: `*${escaped}*`, case_insensitive: true },
          },
        });
        break;
      }
      case 'regex':
        must.push({
          regexp: { [esField]: { value: v, case_insensitive: true } },
        });
        break;
      default:
        break;
    }
  }
  return { must, must_not };
}

function parseBoolFilterValue(v: string): boolean | null {
  const t = v.trim().toLowerCase();
  if (t === 'true' || t === '1') return true;
  if (t === 'false' || t === '0') return false;
  return null;
}

/**
 * Boolean fields cannot use wildcard/regexp in ES the same way; map menu ops to eq/ne semantics.
 * contains / regex → same as eq; not_contains → same as ne.
 */
/**
 * Numeric fields: term queries use JSON numbers. Menu ops map like boolean (no wildcard on numbers).
 */
export function numberFieldRulesToClauses(
  esField: string,
  rules: Array<{ op: HostnameFilterOp; value: string }>
): { must: object[]; must_not: object[] } {
  const must: object[] = [];
  const must_not: object[] = [];
  for (const { op, value } of rules) {
    const v = value.trim();
    if (!v) continue;
    const num = Number(v);
    if (!Number.isFinite(num)) continue;
    const termPayload = { term: { [esField]: num } };
    switch (op) {
      case 'eq':
      case 'contains':
      case 'regex':
        must.push(termPayload);
        break;
      case 'ne':
      case 'not_contains':
        must_not.push(termPayload);
        break;
      default:
        break;
    }
  }
  return { must, must_not };
}

export function booleanFieldRulesToClauses(
  esField: string,
  rules: Array<{ op: HostnameFilterOp; value: string }>
): { must: object[]; must_not: object[] } {
  const must: object[] = [];
  const must_not: object[] = [];
  for (const { op, value } of rules) {
    const boolVal = parseBoolFilterValue(value);
    if (boolVal === null) continue;
    const termPayload = { term: { [esField]: boolVal } };
    switch (op) {
      case 'eq':
      case 'contains':
      case 'regex':
        must.push(termPayload);
        break;
      case 'ne':
      case 'not_contains':
        must_not.push(termPayload);
        break;
      default:
        break;
    }
  }
  return { must, must_not };
}

export function hostnameRulesToClauses(
  rules: Array<{ op: HostnameFilterOp; value: string }>
): { must: object[]; must_not: object[] } {
  return stringFieldRulesToClauses('system_name', rules);
}

export function fieldFilterRulesToClauses(rules: FieldFilterRule[]): {
  must: object[];
  must_not: object[];
} {
  const byField = new Map<string, FieldFilterRule[]>();
  for (const r of rules) {
    const canonical = canonicalDetailField(r.field);
    const list = byField.get(canonical) ?? [];
    list.push(r);
    byField.set(canonical, list);
  }

  const must: object[] = [];
  const must_not: object[] = [];
  for (const [field, list] of Array.from(byField.entries())) {
    const payload: Array<{ op: HostnameFilterOp; value: string }> = list.map(
      (r) => ({ op: r.op, value: r.value })
    );
    // Document deep-links (investigation citations) filter by ES _id via ids query.
    if (field === '_id') {
      const values = list
        .filter((r) => r.op === 'eq' && r.value.trim())
        .map((r) => r.value.trim());
      if (values.length === 1) {
        must.push({ ids: { values } });
      } else if (values.length > 1) {
        must.push({
          bool: {
            should: values.map((v) => ({ ids: { values: [v] } })),
            minimum_should_match: 1,
          },
        });
      }
      for (const r of list) {
        if (r.op === 'ne' && r.value.trim()) {
          must_not.push({ ids: { values: [r.value.trim()] } });
        }
      }
      continue;
    }
    if (field === 'metadata.event_code') {
      const e = evtxEventCodeRulesToClauses(payload);
      must.push(...e.must);
      must_not.push(...e.must_not);
      continue;
    }
    if (field === 'metadata.log_name') {
      const e = evtxLogNameRulesToClauses(payload);
      must.push(...e.must);
      must_not.push(...e.must_not);
      continue;
    }
    const kind = DETAIL_FIELD_KINDS[field] ?? 'string';
    if (kind === 'boolean') {
      const b = booleanFieldRulesToClauses(field, payload);
      must.push(...b.must);
      must_not.push(...b.must_not);
    } else if (kind === 'number') {
      const n = numberFieldRulesToClauses(field, payload);
      must.push(...n.must);
      must_not.push(...n.must_not);
    } else {
      const s = stringFieldRulesToClauses(field, payload);
      must.push(...s.must);
      must_not.push(...s.must_not);
    }
  }
  return { must, must_not };
}
