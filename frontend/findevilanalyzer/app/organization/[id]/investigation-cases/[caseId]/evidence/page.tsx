import { redirect } from "next/navigation";

/** Legacy path — Evidence is an in-page panel on the case detail. */
export default async function InvestigationCaseEvidencePage({
  params,
}: {
  params: Promise<{ id: string; caseId: string }>;
}) {
  const { id, caseId } = await params;
  redirect(`/organization/${id}/investigation-cases/${caseId}?view=evidence`);
}
