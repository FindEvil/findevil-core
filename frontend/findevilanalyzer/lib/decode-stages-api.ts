import { apiFetch } from "@/lib/api-client";

export type DecodeStage = {
  id: string;
  label: string;
  kind: string;
  preview: string;
  sha256?: string;
  byte_length?: number;
};

export type DecodeStageArtifact = {
  document_ref: {
    index: string;
    doc_id: string;
    organization_id: number;
  };
  stages: DecodeStage[];
  default_stage_id: string;
  source?: string;
  job_id?: string | null;
  updated_at?: string | null;
};

export async function fetchDecodeStageArtifact(
  orgId: number | string,
  index: string,
  docId: string
): Promise<DecodeStageArtifact | null> {
  const params = new URLSearchParams({ index, doc_id: docId });
  const res = await apiFetch(
    `/api/organizations/${orgId}/decode-stage-artifacts/?${params.toString()}`
  );
  if (res.status === 404) return null;
  if (!res.ok) return null;
  return (await res.json()) as DecodeStageArtifact;
}
