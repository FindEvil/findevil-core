import { parse, parseAllDocuments } from "yaml"
import { apiFetch } from "@/lib/api-client"
import {
  isPlatformPackDetection,
  type DetectionLibraryDetail,
} from "@/lib/detection-library"
import {
  extractEvidenceTexts,
  extractSigmaMatchNeedles,
  findHighlightSpans,
  type HighlightSpan,
} from "@/lib/sigma-match-highlight"

export interface DetectionLogSource {
  id: string
  label: string
  index: string
}

export interface CompileResponse {
  valid: boolean
  errors: string[]
  esql: string | null
  index: string | null
  logsource: Record<string, unknown> | null
}

export interface DetectionTestRecord {
  _id: string
  index: string
  system_name?: string
  case_name?: string
  time?: string
  search_blob?: string
}

export interface DetectionTestResponse {
  records: DetectionTestRecord[]
  total: number
  capped: boolean
  esql: string
  index: string
  errors?: string[]
}

async function parseApiError(res: Response, fallback: string): Promise<string> {
  try {
    const body = (await res.json()) as { error?: string; detail?: string; errors?: string[] }
    if (body.errors?.length) return body.errors.join("; ")
    return body.error || body.detail || fallback
  } catch {
    return fallback
  }
}

const COMPILE_INDEX_ALIASES: Record<string, string> = {
  ual: "useraccesslogging",
  eventlog: "evtx",
}

function sigmaYamlDocs(content: string): Record<string, unknown>[] {
  try {
    const docs = parseAllDocuments(content)
      .map((doc) => doc.toJSON())
      .filter(
        (value): value is Record<string, unknown> =>
          !!value && typeof value === "object" && !Array.isArray(value)
      )
    if (docs.length) return docs
  } catch {
    /* fall through to single-doc parse */
  }
  try {
    const parsed = parse(content)
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return [parsed as Record<string, unknown>]
    }
  } catch {
    return []
  }
  return []
}

export function logSourceIdFromSigmaContent(
  content: string,
  sources: DetectionLogSource[]
): string {
  const fallback = sources.find((row) => row.id === "evtx")?.id || sources[0]?.id || "evtx"
  const ids = new Set(sources.map((row) => row.id))
  for (const parsed of sigmaYamlDocs(content)) {
    const logsource = parsed.logsource
    if (!logsource || typeof logsource !== "object" || Array.isArray(logsource)) continue
    const category = String((logsource as { category?: unknown }).category || "")
      .trim()
      .toLowerCase()
    if (!category) continue
    const mapped = COMPILE_INDEX_ALIASES[category] || category
    if (ids.has(mapped)) return mapped
  }
  return fallback
}

export function applyLogSourceToSigmaContent(content: string, logSourceId: string): string {
  const category = logSourceId.trim()
  if (!category) return content
  const docs = parseAllDocuments(content)
  if (!docs.length) return content
  let changed = false
  for (const doc of docs) {
    const data = doc.toJSON()
    if (!data || typeof data !== "object" || Array.isArray(data)) continue
    if (!("detection" in data) && !("logsource" in data)) continue
    const existing = (data as { logsource?: unknown }).logsource
    const merged =
      existing && typeof existing === "object" && !Array.isArray(existing)
        ? { ...(existing as Record<string, unknown>), product: "windows", category }
        : { product: "windows", category }
    doc.set("logsource", merged)
    changed = true
  }
  if (!changed) return content
  return docs.map((doc) => String(doc)).join("")
}

export function looksLikeStarterSigma(
  content: string,
  opts: { logSourceId: string; ruleId: string }
): boolean {
  const title = titleFromSigmaContent(content)
  const normalized = content.trim()
  return [starterSigmaYaml({ ...opts, title }), starterSigmaYaml(opts)].some(
    (candidate) => candidate.trim() === normalized
  )
}

export async function listDetectionLogSources(): Promise<DetectionLogSource[]> {
  const res = await apiFetch("/api/detections/log-sources/")
  if (!res.ok) throw new Error(await parseApiError(res, "Failed to load log sources"))
  const data = (await res.json()) as { log_sources: DetectionLogSource[] }
  return data.log_sources ?? []
}

export async function compileDetectionSigma(body: {
  content: string
  log_source?: string | null
}): Promise<CompileResponse> {
  const res = await apiFetch("/api/detections/compile/", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  })
  if (!res.ok) throw new Error(await parseApiError(res, "Compile failed"))
  return res.json()
}

export async function createPlatformDetection(body: {
  content: string
  name?: string
  description?: string
  log_source?: string | null
}): Promise<{ detection: DetectionLibraryDetail }> {
  const res = await apiFetch("/api/detections/", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  })
  if (!res.ok) throw new Error(await parseApiError(res, "Failed to save Detection"))
  return res.json()
}

export async function updatePlatformDetection(
  id: number,
  body: { content: string; name?: string; description?: string; log_source?: string | null }
): Promise<{ detection: DetectionLibraryDetail }> {
  const res = await apiFetch(`/api/detections/${id}/`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  })
  if (!res.ok) throw new Error(await parseApiError(res, "Failed to save Detection"))
  return res.json()
}

export async function testDetection(body: {
  organization_id: number
  host?: string | null
  content?: string
  detection_id?: number
  log_source?: string | null
  size?: number
}): Promise<DetectionTestResponse> {
  const res = await apiFetch("/api/detections/test/", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  })
  if (!res.ok) throw new Error(await parseApiError(res, "Test failed"))
  return res.json()
}

export function detectionEditorHref(id: number | string | "new"): string {
  return id === "new" ? "/detections/new" : `/detections/${id}`
}

export function canSavePlatformDetection(opts: {
  isStaff: boolean
  isNew: boolean
  sourceRepo?: string | null
}): boolean {
  if (!opts.isStaff) return false
  if (opts.isNew) return true
  return isPlatformPackDetection({ source_repo: opts.sourceRepo })
}

export const ALL_HOSTS_VALUE = "__all__"

const STARTER_SELECTION: Record<string, string> = {
  evtx: "    EventID: 1",
  mft: "    file.path|contains: 'TODO'",
  usnjrnl: "    file.path|contains: 'TODO'",
  logfile: "    file.path|contains: 'TODO'",
  lnk: "    file.path|contains: 'TODO'",
  prefetch: "    file.path|contains: 'TODO'",
  shellbags: "    file.path|contains: 'TODO'",
  jumplist: "    file.path|contains: 'TODO'",
  amcache: "    file.path|contains: 'TODO'",
  shimcache: "    file.path|contains: 'TODO'",
  browser_activity: "    class_uid: 4002",
}

export function newDetectionRuleId(): string {
  return crypto.randomUUID()
}

export function titleFromSigmaContent(content: string): string | undefined {
  try {
    const parsed = parse(content) as { title?: unknown } | null
    const title = String(parsed?.title || "").trim()
    return title || undefined
  } catch {
    return undefined
  }
}

export function starterSigmaYaml(opts: {
  logSourceId: string
  ruleId: string
  title?: string
}): string {
  const title = (opts.title || "New Detection").trim() || "New Detection"
  const category = opts.logSourceId || "evtx"
  const selection = STARTER_SELECTION[category] || "    class_uid: 1001"
  return [
    `title: ${title}`,
    `id: ${opts.ruleId}`,
    "logsource:",
    "  product: windows",
    `  category: ${category}`,
    "detection:",
    "  selection:",
    selection,
    "  condition: selection",
    "level: medium",
    "",
  ].join("\n")
}

type HostRow = {
  id: number
  name?: string
  hostname?: string
  folder_path?: string
  system_name_for_es?: string
  pipeline_status?: string
}

export type DetectionTestHostOption = {
  value: string
  label: string
}

function hostIdentity(row: HostRow): string {
  return (row.hostname || row.name || row.folder_path || "").trim()
}

function hostQueryValue(row: HostRow): string {
  return (
    row.system_name_for_es ||
    row.folder_path ||
    row.hostname ||
    row.name ||
    ""
  ).trim()
}

function hostLabel(row: HostRow): string {
  const identity = hostIdentity(row)
  const folder = (row.folder_path || "").trim()
  if (row.hostname?.trim()) return row.hostname.trim()
  if (row.name?.trim() && row.name.trim() !== folder) return row.name.trim()
  return identity
}

function labelQuality(row: HostRow): number {
  const folder = (row.folder_path || "").trim().toLowerCase()
  const hostname = (row.hostname || "").trim()
  const name = (row.name || "").trim()
  if (hostname && hostname.toLowerCase() !== folder) return 2
  if (name && name.toLowerCase() !== folder) return 1
  return 0
}

const PIPELINE_HAS_WORK = new Set(["processing", "ready", "error"])

function preferHostRow(existing: HostRow, next: HostRow): HostRow {
  const existingWork = PIPELINE_HAS_WORK.has(existing.pipeline_status || "")
  const nextWork = PIPELINE_HAS_WORK.has(next.pipeline_status || "")
  if (nextWork && !existingWork) return next
  if (nextWork === existingWork) {
    const qualityDelta = labelQuality(next) - labelQuality(existing)
    if (qualityDelta > 0) return next
    if (qualityDelta === 0 && next.id > existing.id) return next
  }
  return existing
}

function uniqueHostRows(systems: HostRow[], keyFn: (row: HostRow) => string): HostRow[] {
  const unique = new Map<string, HostRow>()
  for (const row of systems) {
    const key = keyFn(row).toLowerCase()
    if (!key) continue
    const existing = unique.get(key)
    unique.set(key, existing ? preferHostRow(existing, row) : row)
  }
  return [...unique.values()]
}

export function detectionTestHostOptions(systems: HostRow[]): DetectionTestHostOption[] {
  const byIdentity = uniqueHostRows(systems, hostIdentity)
  const byValue = uniqueHostRows(byIdentity, hostQueryValue)
  const withWork = byValue.filter((row) => PIPELINE_HAS_WORK.has(row.pipeline_status || ""))
  const chosen = withWork.length > 0 ? withWork : byValue
  const seen = new Set<string>()
  const hosts: DetectionTestHostOption[] = []
  for (const row of chosen) {
    const value = hostQueryValue(row)
    const valueKey = value.toLowerCase()
    if (!value || seen.has(valueKey)) continue
    seen.add(valueKey)
    hosts.push({ value, label: hostLabel(row) })
  }
  hosts.sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: "base" }))
  return [{ value: ALL_HOSTS_VALUE, label: "All hosts" }, ...hosts]
}

const SNIPPET_MAX = 180
const SNIPPET_PAD = 48

export type DetectionTestPreview = {
  timeLabel: string
  lastLabel?: string
  eventLabel: string
  evidenceLabel: string
  evidenceText: string
  highlightSpans: HighlightSpan[]
}

function parseSearchBlob(blob?: string): Record<string, unknown> | null {
  if (!blob?.trim()) return null
  try {
    const parsed = JSON.parse(blob) as unknown
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null
    return parsed as Record<string, unknown>
  } catch {
    return null
  }
}

function nestedString(source: Record<string, unknown> | null, path: string[]): string {
  let current: unknown = source
  for (const key of path) {
    if (!current || typeof current !== "object") return ""
    current = (current as Record<string, unknown>)[key]
  }
  return typeof current === "string" ? current.trim() : ""
}

export function formatDetectionTestTime(
  raw?: string,
  source?: Record<string, unknown> | null
): string {
  const isoFromSource =
    nestedString(source || null, ["@timestamp"]) ||
    nestedString(source || null, ["metadata", "original_time"])
  const candidate = (raw || "").trim() || isoFromSource
  if (!candidate) return "—"
  if (/^\d+$/.test(candidate)) {
    const n = Number(candidate)
    const ms = candidate.length <= 10 ? n * 1000 : n
    const d = new Date(ms)
    if (!Number.isNaN(d.getTime())) {
      return d.toISOString().replace("T", " ").slice(0, 19) + " UTC"
    }
  }
  const d = new Date(candidate)
  if (!Number.isNaN(d.getTime())) {
    return d.toISOString().replace("T", " ").slice(0, 19) + " UTC"
  }
  return candidate
}

function clipEvidenceSnippet(
  text: string,
  needles: ReturnType<typeof extractSigmaMatchNeedles>
): { text: string; offset: number; prefixLen: number } {
  if (text.length <= SNIPPET_MAX) return { text, offset: 0, prefixLen: 0 }
  const spans = findHighlightSpans(text, needles)
  const matchStart = spans[0]?.start ?? 0
  const matchEnd = spans[0]?.end ?? matchStart
  const start = Math.max(0, matchStart - SNIPPET_PAD)
  const end = Math.min(text.length, Math.max(start + SNIPPET_MAX, matchEnd + SNIPPET_PAD))
  const slice = text.slice(start, end)
  const prefix = start > 0 ? "…" : ""
  const suffix = end < text.length ? "…" : ""
  return { text: `${prefix}${slice}${suffix}`, offset: start, prefixLen: prefix.length }
}

function formatList(value: unknown, limit = 8): string {
  const items = Array.isArray(value)
    ? value.map((item) => String(item).trim()).filter(Boolean)
    : typeof value === "string"
      ? value
          .split(/[,\s]+/)
          .map((item) => item.trim())
          .filter(Boolean)
      : []
  if (!items.length) return ""
  const shown = items.slice(0, limit)
  const extra = items.length > limit ? ` +${items.length - limit}` : ""
  return `${shown.join(", ")}${extra}`
}

export function detectionTestPreview(
  record: DetectionTestRecord,
  sigmaContent: string
): DetectionTestPreview {
  const source = parseSearchBlob(record.search_blob)
  const statsCount = source?.event_count
  const eventCount =
    typeof statsCount === "number"
      ? statsCount
      : typeof statsCount === "string" && statsCount.trim()
        ? Number(statsCount)
        : null
  if (eventCount != null && !Number.isNaN(eventCount)) {
    const lastExt = String(source?.last_ext || "").trim()
    const suffixes = lastExt || formatList(source?.extensions)
    const lastLabel = formatDetectionTestTime(
      nestedString(source, ["last_seen"]) || undefined,
      source
    )
    return {
      timeLabel: formatDetectionTestTime(
        nestedString(source, ["first_seen"]) || record.time || undefined,
        source
      ),
      lastLabel: lastLabel === "—" ? undefined : lastLabel,
      eventLabel: suffixes ? `${eventCount} · ${suffixes}` : String(eventCount),
      evidenceLabel: "Updates",
      evidenceText: suffixes
        ? `${eventCount} files ending .${suffixes}`
        : `${eventCount} file updates`,
      highlightSpans: [],
    }
  }
  const needles = extractSigmaMatchNeedles(sigmaContent)
  const evidence = extractEvidenceTexts(source)
  const matched =
    evidence.find((row) => findHighlightSpans(row.text, needles).length > 0) || evidence[0]
  const rawText = matched?.text || (record.search_blob || "").trim()
  const clipped = clipEvidenceSnippet(rawText, needles)
  const spans = findHighlightSpans(rawText, needles)
    .map((span) => ({
      ...span,
      start: span.start - clipped.offset + clipped.prefixLen,
      end: span.end - clipped.offset + clipped.prefixLen,
    }))
    .filter((span) => span.end > 0 && span.start < clipped.text.length)
    .map((span) => ({
      ...span,
      start: Math.max(0, span.start),
      end: Math.min(clipped.text.length, span.end),
    }))
  return {
    timeLabel: formatDetectionTestTime(record.time, source),
    eventLabel: nestedString(source, ["metadata", "event_code"]),
    evidenceLabel: matched?.label || "Record",
    evidenceText: clipped.text || "—",
    highlightSpans: spans,
  }
}

export function latestEsqlPackRun<
  T extends { system_id?: number; processed_file_id?: number | null },
>(runs: T[], systemId: number): T | null {
  return (
    runs.find((row) => row.system_id === systemId && row.processed_file_id == null) ||
    null
  )
}

export async function startEsqlPackRun(
  orgId: number | string,
  systemId: number | string
): Promise<{
  run: {
    id: number
    status: string
    rules_total: number
    rules_completed: number
    findings_emitted: number
    error: string
  }
}> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/systems/${systemId}/esql-pack-run/`,
    { method: "POST" }
  )
  if (!res.ok) throw new Error(await parseApiError(res, "Failed to start pack run"))
  return res.json()
}
