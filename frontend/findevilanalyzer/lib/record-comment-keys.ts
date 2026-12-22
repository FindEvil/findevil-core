import { apiFetch } from '@/lib/api-client'

/** Stable key for comment presence maps; must match Django `record_comments_presence` encoding. */
export function recordCommentPresenceKey(esIndex: string, esDocId: string): string {
  return `${encodeURIComponent(esIndex)}::${encodeURIComponent(esDocId)}`
}

export type CommentAuthorPreview = {
  username: string
  first_name: string
  last_name: string
  avatar_url: string | null
}

export type LatestCommentPreview = {
  body: string
  count: number
  author: CommentAuthorPreview
  created_at: string | null
}

export async function fetchRecordCommentPresence(
  caseId: number,
  records: Array<{ es_index: string; es_doc_id: string }>
): Promise<Record<string, boolean>> {
  if (records.length === 0) return {}
  const chunkSize = 500
  const out: Record<string, boolean> = {}
  for (let i = 0; i < records.length; i += chunkSize) {
    const slice = records.slice(i, i + chunkSize)
    const res = await apiFetch(`/api/organizations/${caseId}/record-comments/presence/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ records: slice }),
    })
    if (!res.ok) {
      const err = await res.json().catch(() => ({}))
      throw new Error((err as { error?: string }).error || res.statusText)
    }
    const data = (await res.json()) as { presence?: Record<string, boolean> }
    Object.assign(out, data.presence ?? {})
  }
  return out
}

/** Same as batch presence, plus per-record comment author & latest comment previews (incident timeline). */
export async function fetchRecordCommentPresenceWithAuthors(
  caseId: number,
  records: Array<{ es_index: string; es_doc_id: string }>
): Promise<{
  presence: Record<string, boolean>
  authors: Record<string, CommentAuthorPreview[]>
  latestComments: Record<string, LatestCommentPreview>
}> {
  if (records.length === 0) {
    return { presence: {}, authors: {}, latestComments: {} }
  }
  const chunkSize = 500
  const presence: Record<string, boolean> = {}
  const authors: Record<string, CommentAuthorPreview[]> = {}
  const latestComments: Record<string, LatestCommentPreview> = {}
  for (let i = 0; i < records.length; i += chunkSize) {
    const slice = records.slice(i, i + chunkSize)
    const res = await apiFetch(`/api/organizations/${caseId}/record-comments/presence/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ records: slice, include_authors: true }),
    })
    if (!res.ok) {
      const err = await res.json().catch(() => ({}))
      throw new Error((err as { error?: string }).error || res.statusText)
    }
    const data = (await res.json()) as {
      presence?: Record<string, boolean>
      authors?: Record<string, CommentAuthorPreview[]>
      latest_comments?: Record<string, LatestCommentPreview>
    }
    Object.assign(presence, data.presence ?? {})
    Object.assign(authors, data.authors ?? {})
    Object.assign(latestComments, data.latest_comments ?? {})
  }
  return { presence, authors, latestComments }
}

type RecordCommentBody = {
  body?: string
  created_at?: string
}

/** Comment text for CSV export, keyed like presence maps. Oldest comment first. */
export async function fetchRecordCommentBodies(
  caseId: number,
  records: Array<{ es_index: string; es_doc_id: string }>
): Promise<Record<string, string>> {
  if (records.length === 0) return {}
  const out: Record<string, string> = {}
  await Promise.all(
    records.map(async (record) => {
      const q = new URLSearchParams({
        es_index: record.es_index,
        es_doc_id: record.es_doc_id,
      })
      const res = await apiFetch(
        `/api/organizations/${caseId}/record-comments/?${q.toString()}`
      )
      if (!res.ok) return
      const data = (await res.json()) as RecordCommentBody[]
      if (!Array.isArray(data) || data.length === 0) return
      const bodies = [...data]
        .sort((a, b) => {
          const aMs = Date.parse(String(a.created_at ?? ''))
          const bMs = Date.parse(String(b.created_at ?? ''))
          return (Number.isNaN(aMs) ? 0 : aMs) - (Number.isNaN(bMs) ? 0 : bMs)
        })
        .map((c) => (typeof c.body === 'string' ? c.body.trim() : ''))
        .filter(Boolean)
      if (bodies.length === 0) return
      out[recordCommentPresenceKey(record.es_index, record.es_doc_id)] =
        bodies.join(' | ')
    })
  )
  return out
}
