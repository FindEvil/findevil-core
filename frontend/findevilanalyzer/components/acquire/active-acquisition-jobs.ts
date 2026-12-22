import { apiFetch } from "@/lib/api-client";
import type { AcquisitionJobResult } from "./types";

type JobsFetcher = (url: string) => Promise<Response>;

/**
 * Best-effort poll of active org acquisition jobs.
 * Network failures return null instead of throwing so a background interval
 * cannot surface Next.js "Failed to fetch" overlays over the acquire wizard.
 */
export async function loadActiveAcquisitionJobs(
  organizationId: number,
  fetcher: JobsFetcher = apiFetch
): Promise<AcquisitionJobResult[] | null> {
  try {
    const res = await fetcher(
      `/api/organizations/${organizationId}/acquisition-jobs/?active=1`
    );
    if (!res.ok) {
      return null;
    }
    const data = (await res.json()) as { jobs?: unknown };
    return (Array.isArray(data.jobs) ? data.jobs : []) as AcquisitionJobResult[];
  } catch {
    return null;
  }
}
