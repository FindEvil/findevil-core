export type DetectionLibraryType = "yara" | "sigma" | "suricata"

export const PLATFORM_PACK_SOURCE_REPO = "https://find-evil.app/pack/platform"

export interface DetectionLibrarySummary {
  id: number | string
  name: string
  type: DetectionLibraryType
  description: string
  created_at: string
  updated_at?: string
  source_repo?: string | null
  source_path?: string | null
  category?: string | null
  is_enabled: boolean
}

export function isPlatformPackDetection(detection: {
  source_repo?: string | null
}): boolean {
  return (detection.source_repo || "").replace(/\/$/, "") === PLATFORM_PACK_SOURCE_REPO
}

export interface DetectionLibraryDetail extends DetectionLibrarySummary {
  content: string
  rule_id?: string
}

export function filterDetectionLibrary<T extends { name: string; type: string }>(
  detections: T[],
  opts: { query: string; type: string | null }
): T[] {
  const searchLower = opts.query.toLowerCase()
  const typeFilter = opts.type
  return detections.filter((detection) => {
    return (
      detection.name.toLowerCase().includes(searchLower) &&
      (!typeFilter || detection.type.toUpperCase() === typeFilter)
    )
  })
}
