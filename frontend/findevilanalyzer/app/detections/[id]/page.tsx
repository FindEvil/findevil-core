"use client"

import * as React from "react"
import { useParams } from "next/navigation"
import { DetectionEditor } from "@/components/DetectionEditor"
import { apiFetch } from "@/lib/api-client"
import type { DetectionLibraryDetail } from "@/lib/detection-library"

export default function DetectionDetailPage() {
  const params = useParams()
  const id = params?.id
  const [detection, setDetection] = React.useState<DetectionLibraryDetail | null>(null)
  const [error, setError] = React.useState<string | null>(null)

  React.useEffect(() => {
    if (!id) return
    void (async () => {
      try {
        const res = await apiFetch(`/api/detections/${id}/`)
        if (!res.ok) throw new Error(`Failed to load Detection (${res.status})`)
        const data = (await res.json()) as { detection: DetectionLibraryDetail }
        setDetection(data.detection)
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load Detection")
      }
    })()
  }, [id])

  if (error) {
    return <p className="p-6 text-sm text-destructive">{error}</p>
  }
  if (!detection) {
    return <p className="p-6 text-sm text-muted-foreground">Loading Detection…</p>
  }
  return <DetectionEditor detection={detection} />
}
