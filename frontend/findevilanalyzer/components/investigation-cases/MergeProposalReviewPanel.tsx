"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import {
  caseDetailHref,
  confirmMergeProposal,
  dismissMergeProposal,
  type MergeProposal,
  InvestigationCasesApiError,
} from "@/lib/investigation-cases-api";

export function MergeProposalReviewPanel({
  orgId,
  proposals,
  onChanged,
}: {
  orgId: string;
  proposals: MergeProposal[];
  onChanged: () => void;
}) {
  const router = useRouter();
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const confirm = async (p: MergeProposal) => {
    setBusyId(p.id);
    setError(null);
    try {
      const result = await confirmMergeProposal(orgId, p.id);
      onChanged();
      router.push(caseDetailHref(orgId, result.survivor_case.id));
    } catch (e) {
      setError(e instanceof InvestigationCasesApiError ? e.message : "Confirm failed");
    } finally {
      setBusyId(null);
    }
  };

  const dismiss = async (p: MergeProposal) => {
    setBusyId(p.id);
    setError(null);
    try {
      await dismissMergeProposal(orgId, p.id);
      onChanged();
    } catch (e) {
      setError(e instanceof InvestigationCasesApiError ? e.message : "Dismiss failed");
    } finally {
      setBusyId(null);
    }
  };

  if (!proposals.length) return null;

  return (
    <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 space-y-3">
      <p className="text-sm font-medium">Pending merge proposals</p>
      <p className="text-xs text-muted-foreground">
        Agent/human proposed merges require human confirm — never auto-executed.
      </p>
      {error ? <p className="text-xs text-destructive">{error}</p> : null}
      {proposals.map((p) => (
        <div
          key={p.id}
          className="rounded border border-border bg-background/60 p-3 space-y-2"
        >
          <p className="text-sm">
            Survivor <code className="font-mono text-xs">{p.survivor_case_id}</code> ← merge{" "}
            {p.merged_case_ids.map((id) => (
              <code key={id} className="font-mono text-xs mr-1">
                {id}
              </code>
            ))}
          </p>
          {p.rationale ? (
            <p className="text-xs text-muted-foreground">{p.rationale}</p>
          ) : null}
          {p.overlap_summary ? (
            <p className="text-xs text-muted-foreground">
              Overlap: {p.overlap_summary.shared_ioc_count ?? 0} IOCs,{" "}
              {p.overlap_summary.shared_identity_count ?? 0} identities,{" "}
              {p.overlap_summary.shared_lead_count ?? 0} leads
            </p>
          ) : null}
          <div className="flex gap-2">
            <Button
              type="button"
              size="sm"
              disabled={busyId !== null}
              onClick={() => void confirm(p)}
            >
              {busyId === p.id ? "Confirming…" : "Confirm merge"}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busyId !== null}
              onClick={() => void dismiss(p)}
            >
              Dismiss
            </Button>
          </div>
        </div>
      ))}
    </div>
  );
}
