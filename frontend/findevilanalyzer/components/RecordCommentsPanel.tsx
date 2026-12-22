"use client"

import { useCallback, useEffect, useState } from "react"
import { format, formatDistanceToNow } from "date-fns"
import { Loader2, Send } from "lucide-react"
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { apiFetch } from "@/lib/api-client"
import { cn } from "@/lib/utils"

export type RecordCommentItem = {
  id: number
  body: string
  created_at: string
  username: string
  first_name: string
  last_name: string
  avatar_url: string | null
}

/** Prefer "First Last" when either name is set; otherwise the login username. */
function commentAuthorDisplayName(c: RecordCommentItem): string {
  const f = c.first_name?.trim() ?? ""
  const l = c.last_name?.trim() ?? ""
  const combined = [f, l].filter(Boolean).join(" ").trim()
  if (combined) return combined
  return c.username?.trim() || "Unknown"
}

function commentInitials(c: RecordCommentItem): string {
  const f = c.first_name?.trim()
  const l = c.last_name?.trim()
  if (f || l) {
    return `${f?.[0] ?? ""}${l?.[0] ?? ""}`.toUpperCase().slice(0, 2) || c.username.slice(0, 2).toUpperCase()
  }
  return c.username.slice(0, 2).toUpperCase()
}

export interface RecordCommentsPanelProps {
  caseId: number | null | undefined
  esIndex: string
  esDocId: string
  caseName: string | undefined
  className?: string
  /** Called after a comment is successfully created (e.g. refresh presence indicators). */
  onCommentCreated?: () => void
  /** When false, omit the "Comments" heading (e.g. side column supplies its own title). */
  showHeading?: boolean
}

export function RecordCommentsPanel({
  caseId,
  esIndex,
  esDocId,
  caseName,
  className,
  onCommentCreated,
  showHeading = true,
}: RecordCommentsPanelProps) {
  const [comments, setComments] = useState<RecordCommentItem[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [draft, setDraft] = useState("")
  const [submitting, setSubmitting] = useState(false)

  const load = useCallback(async () => {
    if (caseId == null || !caseName) return
    setLoading(true)
    setError(null)
    try {
      const q = new URLSearchParams({
        es_index: esIndex,
        es_doc_id: esDocId,
      })
      const res = await apiFetch(`/api/organizations/${caseId}/record-comments/?${q.toString()}`)
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error((err as { error?: string }).error || res.statusText)
      }
      const data = (await res.json()) as RecordCommentItem[]
      const sorted = [...data].sort(
        (a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime()
      )
      setComments(sorted)
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load comments")
      setComments([])
    } finally {
      setLoading(false)
    }
  }, [caseId, esIndex, esDocId, caseName])

  useEffect(() => {
    void load()
  }, [load])

  const submit = async () => {
    const text = draft.trim()
    if (!text || caseId == null || !caseName) return
    setSubmitting(true)
    setError(null)
    try {
      const res = await apiFetch(`/api/organizations/${caseId}/record-comments/`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          es_index: esIndex,
          es_doc_id: esDocId,
          body: text,
          case_name: caseName,
        }),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error((err as { error?: string }).error || res.statusText)
      }
      const created = (await res.json()) as RecordCommentItem
      setComments((prev) => [...prev, created])
      setDraft("")
      onCommentCreated?.()
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to post comment")
    } finally {
      setSubmitting(false)
    }
  }

  if (caseId == null || !caseName) {
    return (
      <div className={cn("p-4 text-sm text-muted-foreground", className)}>
        Comments are available when viewing a record in a case context (case id and case name).
      </div>
    )
  }

  return (
    <div
      className={cn(
        "flex flex-col h-full",
        showHeading ? "min-h-[280px]" : "min-h-0",
        className
      )}
    >
      {showHeading ? (
        <div className="text-sm font-semibold mb-3">Comments</div>
      ) : null}

      {error && (
        <div className="text-sm text-destructive mb-2" role="alert">
          {error}
        </div>
      )}

      <div className="flex-1 overflow-y-auto space-y-4 pr-1 min-h-0 mb-3">
        {loading && (
          <div className="flex items-center gap-2 text-muted-foreground text-sm">
            <Loader2 className="h-4 w-4 animate-spin" />
            Loading comments…
          </div>
        )}
        {!loading && comments.length === 0 && (
          <p className="text-sm text-muted-foreground">No comments yet.</p>
        )}
        {comments.map((c) => (
          <div key={c.id} className="flex gap-3">
            <Avatar className="h-9 w-9 shrink-0">
              {c.avatar_url ? (
                <AvatarImage src={c.avatar_url} alt="" />
              ) : null}
              <AvatarFallback className="text-xs">{commentInitials(c)}</AvatarFallback>
            </Avatar>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0">
                <span className="text-sm font-medium text-foreground">{commentAuthorDisplayName(c)}</span>
                <span className="text-xs text-muted-foreground">
                  {format(new Date(c.created_at), "yyyy-MM-dd HH:mm:ss")}{" "}
                  <span className="text-muted-foreground/80">
                    ({formatDistanceToNow(new Date(c.created_at), { addSuffix: true })})
                  </span>
                </span>
              </div>
              <p className="text-sm text-foreground whitespace-pre-wrap break-words mt-1">{c.body}</p>
            </div>
          </div>
        ))}
      </div>

      <div className="flex gap-2 pt-2 border-t border-border shrink-0">
        <Input
          placeholder="Add comment"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault()
              void submit()
            }
          }}
          disabled={submitting}
          className="flex-1"
        />
        <Button
          type="button"
          size="icon"
          variant="ghost"
          aria-label="Send comment"
          disabled={submitting || !draft.trim()}
          onClick={() => void submit()}
        >
          {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
        </Button>
      </div>
    </div>
  )
}
