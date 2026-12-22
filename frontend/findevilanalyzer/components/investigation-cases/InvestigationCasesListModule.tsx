"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Briefcase } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";
import { useInvestigationAssistantOptional } from "@/forensics-ai/contexts/InvestigationAssistantContext";
import {
  caseDetailHref,
  createInvestigationCase,
  isCasesUiEnabled,
  listInvestigationCases,
  listMergeProposals,
  type CaseSeverity,
  type CaseStatus,
  type InvestigationCase,
  type MergeProposal,
  InvestigationCasesApiError,
} from "@/lib/investigation-cases-api";
import { MergeProposalReviewPanel } from "./MergeProposalReviewPanel";
import { cn } from "@/lib/utils";

export function InvestigationCasesListModule() {
  const router = useRouter();
  const { orgId } = useOrganizationDetailContext();
  const assistant = useInvestigationAssistantOptional();
  const enabled = isCasesUiEnabled(assistant?.status);

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<CaseStatus | "all">("all");
  const [severityFilter, setSeverityFilter] = useState<CaseSeverity | "all">("all");
  const [proposals, setProposals] = useState<MergeProposal[]>([]);
  const [createOpen, setCreateOpen] = useState(false);
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [severity, setSeverity] = useState<CaseSeverity>("medium");
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    if (!enabled) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [list, merges] = await Promise.all([
        listInvestigationCases(orgId, {
          status: statusFilter === "all" ? undefined : statusFilter,
          severity: severityFilter === "all" ? undefined : severityFilter,
        }),
        listMergeProposals(orgId, "proposed"),
      ]);
      setCases(list.results);
      setProposals(merges.results);
    } catch (e) {
      if (e instanceof InvestigationCasesApiError) {
        setError(
          e.code === "investigation_ai_disabled"
            ? "Investigation AI is not enabled for this organization."
            : e.message
        );
      } else {
        setError("Failed to load cases.");
      }
    } finally {
      setLoading(false);
    }
  }, [orgId, enabled, statusFilter, severityFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const onCreate = async () => {
    if (!title.trim() || !summary.trim()) return;
    setCreating(true);
    try {
      const created = await createInvestigationCase(orgId, {
        title: title.trim(),
        summary: summary.trim(),
        severity,
      });
      setCreateOpen(false);
      setTitle("");
      setSummary("");
      setSeverity("medium");
      router.push(caseDetailHref(orgId, created.id));
    } catch (e) {
      setError(e instanceof InvestigationCasesApiError ? e.message : "Create failed");
    } finally {
      setCreating(false);
    }
  };

  if (assistant?.statusLoading) {
    return (
      <Card className="bg-card border-border">
        <CardContent className="py-8 text-sm text-muted-foreground text-center">
          Loading…
        </CardContent>
      </Card>
    );
  }

  if (!enabled) {
    return (
      <Card className="bg-card border-border">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Briefcase className="h-5 w-5" />
            Cases
          </CardTitle>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground">
            Investigation AI is not enabled. Enable it in organization settings to use
            Cases.
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="bg-card border-border">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-foreground">
            <Briefcase className="h-5 w-5" />
            Cases
            {proposals.length > 0 ? (
              <span className="rounded bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-400">
                {proposals.length} merge pending
              </span>
            ) : null}
          </CardTitle>
          <Button type="button" size="sm" onClick={() => setCreateOpen(true)}>
            New case
          </Button>
        </div>
        <p className="text-sm text-muted-foreground">
          Durable breach workbench — distinct from Leads and detection findings.
        </p>
      </CardHeader>
      <CardContent className="space-y-4">
        {proposals.length > 0 ? (
          <MergeProposalReviewPanel
            orgId={orgId}
            proposals={proposals}
            onChanged={() => void load()}
          />
        ) : null}

        <div className="flex flex-wrap gap-3">
          <div className="w-40">
            <Label className="text-xs">Status</Label>
            <Select
              value={statusFilter}
              onValueChange={(v) => setStatusFilter(v as CaseStatus | "all")}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All</SelectItem>
                <SelectItem value="open">Open</SelectItem>
                <SelectItem value="closed">Closed</SelectItem>
                <SelectItem value="merged">Merged</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="w-40">
            <Label className="text-xs">Severity</Label>
            <Select
              value={severityFilter}
              onValueChange={(v) => setSeverityFilter(v as CaseSeverity | "all")}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All</SelectItem>
                <SelectItem value="low">Low</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        {error ? <p className="text-sm text-destructive">{error}</p> : null}
        {loading ? (
          <p className="text-sm text-muted-foreground py-6 text-center">Loading…</p>
        ) : cases.length === 0 ? (
          <div className="rounded-md border border-dashed border-border px-4 py-8 text-center">
            <p className="text-sm text-muted-foreground">
              No investigation cases yet. Cases track durable breach evidence; Leads remain
              lightweight hypotheses.
            </p>
            <Button
              type="button"
              className="mt-3"
              size="sm"
              onClick={() => setCreateOpen(true)}
            >
              New case
            </Button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-muted-foreground">
                  <th className="py-2 pr-3 font-medium">Title</th>
                  <th className="py-2 pr-3 font-medium">Status</th>
                  <th className="py-2 pr-3 font-medium">Severity</th>
                  <th className="py-2 pr-3 font-medium">Source</th>
                  <th className="py-2 pr-3 font-medium">IOCs</th>
                  <th className="py-2 pr-3 font-medium">Updated</th>
                </tr>
              </thead>
              <tbody>
                {cases.map((c) => {
                  const href =
                    c.status === "merged" && c.merged_into_case_id
                      ? caseDetailHref(orgId, c.merged_into_case_id)
                      : caseDetailHref(orgId, c.id);
                  return (
                    <tr
                      key={c.id}
                      role="link"
                      tabIndex={0}
                      className={cn(
                        "border-b border-border/60 cursor-pointer hover:bg-muted/50",
                        "focus-visible:outline-none focus-visible:bg-muted/50"
                      )}
                      onClick={() => router.push(href)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          router.push(href);
                        }
                      }}
                    >
                      <td className="py-2 pr-3">
                        <Link
                          href={href}
                          className="font-medium text-foreground hover:underline"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {c.title}
                        </Link>
                        {c.status === "merged" && c.merged_into_case_id ? (
                          <p className="text-xs text-muted-foreground">
                            Merged into {c.merged_into_case_id}
                          </p>
                        ) : null}
                      </td>
                      <td className="py-2 pr-3 capitalize">{c.status}</td>
                      <td className="py-2 pr-3 capitalize">{c.severity}</td>
                      <td className="py-2 pr-3">{c.source}</td>
                      <td className="py-2 pr-3">{c.iocs?.length ?? 0}</td>
                      <td className="py-2 pr-3 text-muted-foreground">
                        {c.updated_at?.slice(0, 19).replace("T", " ")}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>New investigation case</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <div>
              <Label htmlFor="case-title">Title</Label>
              <Input
                id="case-title"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                maxLength={200}
              />
            </div>
            <div>
              <Label htmlFor="case-summary">Summary</Label>
              <textarea
                id="case-summary"
                className="mt-1 w-full min-h-[100px] rounded-md border border-input bg-background px-3 py-2 text-sm"
                value={summary}
                onChange={(e) => setSummary(e.target.value)}
                maxLength={8000}
              />
            </div>
            <div>
              <Label>Severity</Label>
              <Select
                value={severity}
                onValueChange={(v) => setSeverity(v as CaseSeverity)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="low">Low</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              type="button"
              disabled={creating || !title.trim() || !summary.trim()}
              onClick={() => void onCreate()}
            >
              {creating ? "Creating…" : "Create"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
