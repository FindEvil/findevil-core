import { parse } from 'yaml';

export interface MatchNeedle {
  value: string;
  modifier: 'contains' | 'startswith' | 'endswith' | 'equals';
  field?: string;
  selection?: string;
}

export interface HighlightSpan {
  start: number;
  end: number;
  value: string;
}

const SUPPORTED_FIELD_MODIFIERS = new Set([
  'contains',
  'startswith',
  'endswith',
  'all',
]);

/**
 * Extract literal match needles from a Sigma rule's detection block.
 * Supports contains/startswith/endswith/equals and |all list values.
 * Skips regex, re, cidr, field refs, and wildcards.
 */
export function extractSigmaMatchNeedles(ruleYaml: string): MatchNeedle[] {
  if (!ruleYaml?.trim()) return [];
  let data: unknown;
  try {
    data = parse(ruleYaml);
  } catch {
    return [];
  }
  if (!data || typeof data !== 'object') return [];
  const detection = (data as Record<string, unknown>).detection;
  if (!detection || typeof detection !== 'object') return [];

  const needles: MatchNeedle[] = [];
  for (const [selectionName, selectionVal] of Object.entries(
    detection as Record<string, unknown>
  )) {
    if (selectionName === 'condition' || selectionName === 'timeframe') continue;
    if (!selectionVal || typeof selectionVal !== 'object' || Array.isArray(selectionVal)) {
      continue;
    }
    for (const [fieldKey, raw] of Object.entries(selectionVal as Record<string, unknown>)) {
      const { field, modifier } = parseFieldKey(fieldKey);
      if (modifier === 're' || modifier === 'regex' || modifier === 'cidr') continue;
      collectNeedles(raw, field, modifier, selectionName, needles);
    }
  }
  return needles;
}

function parseFieldKey(fieldKey: string): { field: string; modifier: string | null } {
  const parts = fieldKey.split('|');
  if (parts.length === 1) return { field: fieldKey, modifier: null };
  return { field: parts[0], modifier: parts[1]?.toLowerCase() || null };
}

function collectNeedles(
  raw: unknown,
  field: string,
  modifier: string | null,
  selection: string,
  out: MatchNeedle[]
): void {
  const values = Array.isArray(raw) ? raw : [raw];
  const effective =
    modifier && SUPPORTED_FIELD_MODIFIERS.has(modifier)
      ? (modifier === 'all' ? 'contains' : (modifier as MatchNeedle['modifier']))
      : modifier === null
        ? 'equals'
        : null;
  if (!effective) return;

  for (const v of values) {
    if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') continue;
    const s = String(v);
    if (!s || s.includes('*') || s.includes('?')) continue;
    if (s.includes('%') && s.includes('.')) continue; // field reference heuristic
    out.push({ value: s, modifier: effective, field, selection });
  }
}

/** Find non-overlapping highlight spans for needles in text (case-insensitive). */
export function findHighlightSpans(text: string, needles: MatchNeedle[]): HighlightSpan[] {
  if (!text || needles.length === 0) return [];
  const lower = text.toLowerCase();
  const spans: HighlightSpan[] = [];

  for (const needle of needles) {
    const n = needle.value.toLowerCase();
    if (!n) continue;
    if (needle.modifier === 'equals') {
      if (lower === n) spans.push({ start: 0, end: text.length, value: needle.value });
      continue;
    }
    if (needle.modifier === 'startswith') {
      if (lower.startsWith(n)) spans.push({ start: 0, end: needle.value.length, value: needle.value });
      continue;
    }
    if (needle.modifier === 'endswith') {
      if (lower.endsWith(n)) {
        spans.push({
          start: text.length - needle.value.length,
          end: text.length,
          value: needle.value,
        });
      }
      continue;
    }
    // contains: all occurrences
    let from = 0;
    while (from <= lower.length) {
      const idx = lower.indexOf(n, from);
      if (idx === -1) break;
      spans.push({ start: idx, end: idx + needle.value.length, value: needle.value });
      from = idx + Math.max(1, n.length);
    }
  }

  return mergeSpans(spans);
}

function mergeSpans(spans: HighlightSpan[]): HighlightSpan[] {
  if (spans.length === 0) return [];
  const sorted = [...spans].sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: HighlightSpan[] = [];
  for (const span of sorted) {
    const last = merged[merged.length - 1];
    if (!last || span.start > last.end) {
      merged.push({ ...span });
    } else if (span.end > last.end) {
      last.end = span.end;
    }
  }
  return merged;
}

/** Preferred text fields from an EVTX/OCSF source document for highlight display. */
export function extractEvidenceTexts(source: Record<string, unknown> | null | undefined): {
  label: string;
  text: string;
}[] {
  if (!source) return [];
  const out: { label: string; text: string }[] = [];
  const push = (label: string, text: string) => {
    if (text.trim()) out.push({ label, text });
  };

  const script = source.script;
  if (script && typeof script === "object") {
    const content = (script as Record<string, unknown>).script_content;
    if (typeof content === "string") push("Script content", content);
  }

  const unmapped = source.unmapped;
  if (unmapped && typeof unmapped === "object") {
    const eventData = (unmapped as Record<string, unknown>).evtx_event_data;
    if (eventData && typeof eventData === "object") {
      const scriptBlock = (eventData as Record<string, unknown>).ScriptBlockText;
      if (typeof scriptBlock === "string") push("Script block", scriptBlock);
    }
    const details = (unmapped as Record<string, unknown>).details;
    if (typeof details === "string") push("Details", details);
  }

  const process = source.process;
  if (process && typeof process === "object") {
    const proc = process as Record<string, unknown>;
    if (typeof proc.command_line === "string") push("Command line", proc.command_line);
    if (typeof proc.cmd_line === "string") push("Command line", proc.cmd_line);
  }

  const file = source.file;
  if (file && typeof file === "object") {
    const path = (file as Record<string, unknown>).path;
    if (typeof path === "string") push("File path", path);
  }

  if (typeof source.message === "string") push("Message", source.message);

  const seen = new Set<string>();
  return out.filter((row) => {
    const key = `${row.label}:${row.text}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
