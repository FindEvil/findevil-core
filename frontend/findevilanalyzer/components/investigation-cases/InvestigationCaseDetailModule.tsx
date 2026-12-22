"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { format, formatDistanceToNow } from "date-fns";
import {
  Bot,
  Briefcase,
  Clock,
  Link2,
  UserRound,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";
import { useInvestigationAssistantOptional } from "@/forensics-ai/contexts/InvestigationAssistantContext";
import { AskAssistantButton } from "@/forensics-ai/components/investigation-assistant/AskAssistantButton";
import { CaseSummaryProse } from "@/components/investigation-cases/CaseSummaryProse";
import SystemInfoSidebar from "@/components/SystemInfoSidebar";
import { IdentityInfoSidebar } from "@/components/IdentityInfoSidebar";
import type { Citation } from "@/forensics-ai/lib/investigation-assistant-api";
import {
  buildCaseSummaryEntities,
  type CaseSummaryEntity,
} from "@/lib/case-summary-entities";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import {
  caseDetailHref,
  casesListHref,
  closeInvestigationCase,
  deleteInvestigationCase,
  getInvestigationCase,
  isCasesUiEnabled,
  listCaseHistory,
  listMergeProposals,
  type CaseHistoryEntry,
  type InvestigationCase,
  type MergeProposal,
  InvestigationCasesApiError,
} from "@/lib/investigation-cases-api";
import { cn } from "@/lib/utils";
import {
  EvidenceCitationCard,
  IdentityEvidenceCard,
  IocEvidenceCard,
  MalwareEvidenceCard,
} from "./CaseEvidenceCards";
import { CaseEvidenceTimelineList } from "./CaseEvidenceTimelineList";
import { CaseIndicatorsTable } from "./CaseIndicatorsTable";
import { MergeProposalReviewPanel } from "./MergeProposalReviewPanel";

type CaseDetailPanel = "activity" | "evidence" | "indicators";

function panelFromSearchParams(view: string | null): CaseDetailPanel {
  if (view === "evidence") return "evidence";
  if (view === "indicators") return "indicators";
  return "activity";
}

/** Merge forensic index/label/EVTX surface from case evidence onto history citations. */
function hydrateCitations(
  citations: Citation[] | undefined,
  caseRow: InvestigationCase
): Citation[] {
  const byId = new Map<string, Citation>();
  for (const c of caseRow.evidence_citations || []) {
    if (c?.id) byId.set(String(c.id), c);
  }
  const seen = new Set<string>();
  const out: Citation[] = [];
  for (const c of citations || []) {
    if (!c?.id) continue;
    const key = `${c.type}:${c.id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const richer = byId.get(String(c.id));
    if (richer && c.type === "document") {
      out.push({
        ...c,
        index: c.index || richer.index,
        label: richer.label || c.label,
        event_code: c.event_code || richer.event_code,
        channel: c.channel || richer.channel,
        system_name: c.system_name || richer.system_name || richer.hostname,
        time: c.time || richer.time,
      });
    } else {
      out.push(c);
    }
  }
  return out;
}

function relativeWhen(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return `${formatDistanceToNow(d, { addSuffix: true })} (${format(d, "MMM d, yyyy, h:mm a")})`;
  } catch {
    return iso;
  }
}

function shortWhen(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    return formatDistanceToNow(new Date(iso), { addSuffix: true });
  } catch {
    return iso;
  }
}

function severityTone(severity: string): string {
  switch (severity) {
    case "critical":
      return "bg-destructive/15 text-destructive border-destructive/40";
    case "high":
      return "bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/40";
    case "medium":
      return "bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/40";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

function statusTone(status: string): string {
  switch (status) {
    case "open":
      return "bg-sky-500/15 text-sky-700 dark:text-sky-400 border-sky-500/40";
    case "closed":
      return "bg-muted text-muted-foreground border-border";
    case "merged":
      return "bg-violet-500/15 text-violet-700 dark:text-violet-400 border-violet-500/40";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

function actorLabel(actor: "agent" | "human"): string {
  return actor === "agent" ? "Investigation AI" : "Analyst";
}

function entryTypeLabel(entryType: string): string {
  const map: Record<string, string> = {
    ai_finding: "finding",
    ai_hypothesis: "hypothesis",
    ai_pivot: "pivot",
    human_note: "note",
    status_change: "status change",
    merge: "merge",
    member_added: "evidence",
  };
  return map[entryType] || entryType.replace(/_/g, " ");
}

type FeedItem =
  | { id: string; kind: "opened"; at: string; actor: "agent" | "human" }
  | { id: string; kind: "history"; at: string; entry: CaseHistoryEntry }
  | {
      id: string;
      kind: "member";
      at: string;
      actor: "agent" | "human";
      member:
        | { type: "identity"; index: number }
        | { type: "ioc"; index: number }
        | { type: "malware"; index: number };
    };

function buildFeed(caseRow: InvestigationCase, history: CaseHistoryEntry[]): FeedItem[] {
  const items: FeedItem[] = [];

  for (const entry of history) {
    items.push({
      id: entry.id,
      kind: "history",
      at: entry.created_at,
      entry,
    });
  }

  // Evidence citations render in the chronological Evidence section (by event
  // time), not as Activity attach cards.
  (caseRow.identity_refs || []).forEach((_, index) => {
    items.push({
      id: `id-${index}`,
      kind: "member",
      at: caseRow.updated_at || caseRow.created_at,
      actor: caseRow.source === "ai_created" ? "agent" : "human",
      member: { type: "identity", index },
    });
  });
  (caseRow.iocs || []).forEach((ioc, index) => {
    items.push({
      id: `ioc-${ioc.id}`,
      kind: "member",
      at: ioc.created_at || caseRow.updated_at,
      actor: ioc.source?.startsWith("ai") ? "agent" : caseRow.source === "ai_created" ? "agent" : "human",
      member: { type: "ioc", index },
    });
  });
  (caseRow.malware_families || []).forEach((mf, index) => {
    items.push({
      id: `mf-${mf.id}`,
      kind: "member",
      at: caseRow.updated_at || caseRow.created_at,
      actor: caseRow.source === "ai_created" ? "agent" : "human",
      member: { type: "malware", index },
    });
  });

  // Case opened is the oldest event — keep it at the bottom of a newest-first feed.
  items.push({
    id: `opened-${caseRow.id}`,
    kind: "opened",
    at: caseRow.created_at,
    actor: caseRow.source === "ai_created" ? "agent" : "human",
  });

  items.sort((a, b) => {
    const tb = new Date(b.at).getTime();
    const ta = new Date(a.at).getTime();
    if (tb !== ta) return tb - ta;
    // Stable tie-break: opened always last among same timestamp.
    if (a.kind === "opened") return 1;
    if (b.kind === "opened") return -1;
    return 0;
  });

  return items;
}

export function InvestigationCaseDetailModule() {
  const params = useParams<{ caseId?: string }>();
  const router = useRouter();
  const searchParams = useSearchParams();
  const caseId = String(params?.caseId || "");
  const { orgId, organization } = useOrganizationDetailContext();
  const assistant = useInvestigationAssistantOptional();
  const statusLoading = Boolean(assistant?.statusLoading);
  const enabled = isCasesUiEnabled(assistant?.status);

  const initialPanel = panelFromSearchParams(searchParams.get("view"));
  const [panel, setPanel] = useState<CaseDetailPanel>(initialPanel);
  const [caseRow, setCaseRow] = useState<InvestigationCase | null>(null);
  const [history, setHistory] = useState<CaseHistoryEntry[]>([]);
  const [proposals, setProposals] = useState<MergeProposal[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [closing, setClosing] = useState(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    setPanel(panelFromSearchParams(searchParams.get("view")));
  }, [searchParams]);

  const onPanelChange = (value: string) => {
    const next = panelFromSearchParams(value);
    setPanel(next);
    const qs = new URLSearchParams(searchParams.toString());
    if (next === "activity") qs.delete("view");
    else qs.set("view", next);
    const q = qs.toString();
    router.replace(
      q
        ? `/organization/${orgId}/investigation-cases/${caseId}?${q}`
        : `/organization/${orgId}/investigation-cases/${caseId}`,
      { scroll: false }
    );
  };
  const [systemSidebar, setSystemSidebar] = useState<{
    systemId: number;
    systemName: string;
  } | null>(null);
  const [identitySidebarId, setIdentitySidebarId] = useState<number | null>(null);

  const summaryEntities = useMemo(() => {
    if (!caseRow) return [];
    return buildCaseSummaryEntities(caseRow, organization?.systems || []);
  }, [caseRow, organization?.systems]);

  const onSummaryEntityOpen = useCallback((entity: CaseSummaryEntity) => {
    if (entity.kind === "system" && entity.systemId != null) {
      setIdentitySidebarId(null);
      setSystemSidebar({
        systemId: entity.systemId,
        systemName: entity.hostname || entity.label,
      });
      return;
    }
    if (
      (entity.kind === "identity" || entity.kind === "account") &&
      entity.identityId != null
    ) {
      setSystemSidebar(null);
      setIdentitySidebarId(entity.identityId);
    }
  }, []);

  const load = useCallback(async () => {
    if (statusLoading || !caseId) {
      return;
    }
    if (!enabled) {
      setLoading(false);
      setCaseRow(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const detail = await getInvestigationCase(orgId, caseId);
      if (detail.status === "merged" && detail.merged_into_case_id) {
        router.replace(caseDetailHref(orgId, detail.merged_into_case_id));
        return;
      }
      setCaseRow(detail);
      try {
        const hist = await listCaseHistory(orgId, caseId, "desc");
        setHistory(hist.results);
      } catch {
        setHistory([]);
      }
      try {
        const merges = await listMergeProposals(orgId, "proposed");
        setProposals(
          merges.results.filter(
            (p) =>
              p.survivor_case_id === caseId ||
              p.merged_case_ids.includes(caseId)
          )
        );
      } catch {
        setProposals([]);
      }
    } catch (e) {
      setCaseRow(null);
      if (e instanceof InvestigationCasesApiError) {
        setError(
          e.status === 404
            ? "Case not found"
            : e.code === "investigation_ai_disabled"
              ? "Investigation AI is not enabled."
              : e.message
        );
      } else {
        setError("Failed to load case.");
      }
    } finally {
      setLoading(false);
    }
  }, [orgId, caseId, enabled, statusLoading, router]);

  useEffect(() => {
    void load();
  }, [load]);

  const onClose = async () => {
    if (!caseRow) return;
    setClosing(true);
    try {
      const updated = await closeInvestigationCase(orgId, caseRow.id);
      setCaseRow(updated);
    } catch (e) {
      setError(e instanceof InvestigationCasesApiError ? e.message : "Close failed");
    } finally {
      setClosing(false);
    }
  };

  const onDelete = async () => {
    if (!caseRow) return;
    setDeleting(true);
    try {
      await deleteInvestigationCase(orgId, caseRow.id);
      router.push(casesListHref(orgId));
    } catch (e) {
      setError(e instanceof InvestigationCasesApiError ? e.message : "Delete failed");
      setDeleting(false);
    }
  };

  const feed = useMemo(
    () => (caseRow ? buildFeed(caseRow, history) : []),
    [caseRow, history]
  );

  if (statusLoading || loading) {
    return (
      <Card>
        <CardContent className="py-8 text-center text-sm text-muted-foreground">
          Loading…
        </CardContent>
      </Card>
    );
  }

  if (!enabled) {
    return (
      <Card>
        <CardContent className="py-8 text-sm text-muted-foreground">
          Investigation AI is not enabled for this organization.
        </CardContent>
      </Card>
    );
  }

  if (error || !caseRow) {
    return (
      <Card>
        <CardContent className="flex flex-col gap-3 py-8">
          <p className="text-sm text-destructive">{error || "Case not found"}</p>
          <Button asChild variant="outline" size="sm" className="w-fit">
            <Link href={casesListHref(orgId)}>Back to cases</Link>
          </Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex flex-col gap-1">
          <div className="flex items-center gap-2 text-muted-foreground">
            <Briefcase className="size-4 shrink-0" />
            <Link
              href={casesListHref(orgId)}
              className="text-xs font-medium hover:underline"
            >
              Cases
            </Link>
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-foreground sm:text-2xl">
            {caseRow.title}
          </h1>
          <p className="font-mono text-xs text-muted-foreground">{caseRow.id}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <AskAssistantButton
            selection={{
              module: "investigation-cases",
              investigationCaseIds: [caseRow.id],
              attachments: [
                {
                  kind: "case",
                  id: caseRow.id,
                  label: caseRow.title,
                  subtitle: `${caseRow.severity} · ${caseRow.status}`,
                },
              ],
            }}
          />
          <Button asChild variant="outline" size="sm">
            <Link href={casesListHref(orgId)}>All cases</Link>
          </Button>
          {caseRow.status === "open" ? (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={closing || deleting}
              onClick={() => void onClose()}
            >
              {closing ? "Closing…" : "Close case"}
            </Button>
          ) : null}
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button
                type="button"
                size="sm"
                variant="destructive"
                disabled={deleting || closing}
              >
                {deleting ? "Deleting…" : "Delete case"}
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>Delete this case permanently?</AlertDialogTitle>
                <AlertDialogDescription>
                  This removes the investigation case and its history from the workbench.
                  Forensic evidence in search (Elasticsearch) is not deleted. Linked leads
                  and triage jobs remain. This cannot be undone.
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
                <AlertDialogAction
                  className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
                  disabled={deleting}
                  onClick={(e) => {
                    e.preventDefault();
                    void onDelete();
                  }}
                >
                  {deleting ? "Deleting…" : "Delete permanently"}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </div>
      </div>

      {proposals.length > 0 ? (
        <MergeProposalReviewPanel
          orgId={orgId}
          proposals={proposals}
          onChanged={() => void load()}
        />
      ) : null}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_320px]">
        {/* Main feed */}
        <div className="min-w-0 flex flex-col gap-4">
          {/* Summary */}
          {caseRow.summary ? (
            <section className="rounded-lg border border-border bg-card/40 px-3.5 py-3">
              <CaseSummaryProse
                text={caseRow.summary}
                entities={summaryEntities}
                onEntityOpen={onSummaryEntityOpen}
              />
            </section>
          ) : null}

          <Tabs
            value={panel}
            onValueChange={onPanelChange}
            className="flex flex-col gap-5"
          >
            <TabsList className="h-9 w-fit">
              <TabsTrigger value="activity">Activity</TabsTrigger>
              <TabsTrigger value="evidence">
                Evidence
                {(caseRow.evidence_citations || []).length > 0 ? (
                  <span className="ml-1.5 text-xs text-muted-foreground">
                    {(caseRow.evidence_citations || []).length}
                  </span>
                ) : null}
              </TabsTrigger>
              <TabsTrigger value="indicators">
                Indicators
                {(caseRow.iocs || []).length > 0 ? (
                  <span className="ml-1.5 text-xs text-muted-foreground">
                    {(caseRow.iocs || []).length}
                  </span>
                ) : null}
              </TabsTrigger>
            </TabsList>

            <TabsContent value="activity" className="mt-0 flex flex-col gap-0">
              <ol className="relative flex flex-col gap-5 border-l border-border pl-5">
                {feed.map((item) => (
                  <li key={item.id} className="relative flex flex-col gap-1.5">
                    <span className="absolute -left-[1.45rem] top-1.5 size-2.5 rounded-full border-2 border-background bg-primary" />
                    {item.kind === "opened" ? (
                      <>
                        <FeedMeta
                          actor={item.actor}
                          verb="opened this case"
                          when={item.at}
                        />
                        <div className="rounded-lg border border-border bg-muted/30 px-4 py-3 text-sm">
                          <p className="font-medium">{caseRow.title}</p>
                          {caseRow.summary ? (
                            <CaseSummaryProse
                              text={caseRow.summary}
                              className="mt-1 text-muted-foreground"
                              entities={summaryEntities}
                              onEntityOpen={onSummaryEntityOpen}
                            />
                          ) : null}
                        </div>
                      </>
                    ) : null}

                    {item.kind === "history" ? (
                      <HistoryFeedBlock
                        orgId={orgId}
                        caseRow={caseRow}
                        entry={item.entry}
                        when={item.at}
                      />
                    ) : null}

                    {item.kind === "member" ? (
                      <MemberFeedBlock
                        orgId={orgId}
                        caseRow={caseRow}
                        item={item}
                      />
                    ) : null}
                  </li>
                ))}
              </ol>
            </TabsContent>

            <TabsContent value="evidence" className="mt-0 flex flex-col gap-2.5">
              <p className="text-xs leading-none text-muted-foreground">
                Ordered by forensic event time
              </p>
              <CaseEvidenceTimelineList
                orgId={orgId}
                citations={caseRow.evidence_citations || []}
                caseId={caseRow.id}
                caseTitle={caseRow.title}
              />
            </TabsContent>

            <TabsContent value="indicators" className="mt-0 flex flex-col gap-2.5">
              <p className="text-xs leading-none text-muted-foreground">
                Indicators of compromise attached to this case
              </p>
              <CaseIndicatorsTable orgId={orgId} iocs={caseRow.iocs || []} />
            </TabsContent>
          </Tabs>
        </div>

        {/* Right sidebar */}
        <aside className="flex flex-col gap-4 xl:sticky xl:top-4 xl:self-start">
          <div className="rounded-lg border border-border bg-card px-4 py-4">
            <div className="flex flex-wrap gap-2">
              <span
                className={cn(
                  "inline-flex items-center rounded-md border px-2 py-1 text-xs font-semibold capitalize",
                  severityTone(caseRow.severity)
                )}
              >
                {caseRow.severity}
              </span>
              <span
                className={cn(
                  "inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs font-semibold capitalize",
                  statusTone(caseRow.status)
                )}
              >
                <Clock className="size-3" />
                {caseRow.status}
              </span>
            </div>
            <p className="mt-3 text-xs text-muted-foreground capitalize">
              Source · {caseRow.source.replace(/_/g, " ")}
            </p>

            <Separator className="my-3" />

            <dl className="flex flex-col gap-2 text-xs">
              <div className="flex justify-between gap-2">
                <dt className="text-muted-foreground">Created</dt>
                <dd className="text-right font-medium">{shortWhen(caseRow.created_at)}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-muted-foreground">Updated</dt>
                <dd className="text-right font-medium">{shortWhen(caseRow.updated_at)}</dd>
              </div>
              {caseRow.closed_at ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-muted-foreground">Closed</dt>
                  <dd className="text-right font-medium">{shortWhen(caseRow.closed_at)}</dd>
                </div>
              ) : null}
            </dl>
          </div>

          <div className="rounded-lg border border-border bg-card px-4 py-4">
            <div className="mb-2 flex items-center justify-between">
              <h3 className="text-sm font-semibold">Indicators</h3>
              <span className="text-xs text-muted-foreground">
                {(caseRow.iocs || []).length}
              </span>
            </div>
            {(caseRow.iocs || []).length === 0 ? (
              <p className="text-xs text-muted-foreground">No indicators yet.</p>
            ) : (
              <ul className="flex flex-col gap-2">
                {caseRow.iocs.map((ioc) => (
                  <li
                    key={ioc.id}
                    className="rounded-md border border-border/70 bg-muted/20 px-2.5 py-2"
                  >
                    <p className="text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
                      {ioc.ioc_type}
                    </p>
                    <p className="break-all font-mono text-xs font-medium">{ioc.value}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-lg border border-border bg-card px-4 py-4">
            <div className="mb-2 flex items-center justify-between">
              <h3 className="text-sm font-semibold">Identities</h3>
              <span className="text-xs text-muted-foreground">
                {(caseRow.identity_refs || []).length}
              </span>
            </div>
            {(caseRow.identity_refs || []).length === 0 ? (
              <p className="text-xs text-muted-foreground">None linked.</p>
            ) : (
              <ul className="flex flex-col gap-2">
                {caseRow.identity_refs.map((r) => (
                  <li key={r.identity_id} className="min-w-0">
                    <Link
                      href={`/organization/${orgId}/identity/${r.identity_id}`}
                      className="text-xs font-medium text-foreground hover:underline"
                    >
                      {r.label || `Identity ${r.identity_id}`}
                    </Link>
                    {r.sid ? (
                      <p className="mt-0.5 break-all font-mono text-[10px] text-muted-foreground">
                        {r.sid}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-lg border border-border bg-card px-4 py-4">
            <h3 className="mb-2 flex items-center gap-1.5 text-sm font-semibold">
              <Link2 className="size-3.5" />
              Related
            </h3>
            <div className="flex flex-col gap-3 text-xs">
              <div>
                <p className="mb-1 text-muted-foreground">Leads</p>
                {(caseRow.linked_lead_ids || []).length === 0 ? (
                  <p className="text-muted-foreground">None</p>
                ) : (
                  <ul className="flex flex-col gap-1">
                    {caseRow.linked_lead_ids.map((id) => (
                      <li key={id}>
                        <code className="font-mono text-[11px]">{id}</code>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div>
                <p className="mb-1 text-muted-foreground">Triage jobs</p>
                {(caseRow.linked_triage_job_ids || []).length === 0 &&
                !caseRow.triage_job_id ? (
                  <p className="text-muted-foreground">None</p>
                ) : (
                  <ul className="flex flex-col gap-1">
                    {Array.from(
                      new Set([
                        ...(caseRow.triage_job_id ? [caseRow.triage_job_id] : []),
                        ...(caseRow.linked_triage_job_ids || []),
                      ])
                    ).map((id) => (
                      <li key={id}>
                        <code className="font-mono text-[11px]">{id}</code>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              {(caseRow.malware_families || []).length > 0 ? (
                <div>
                  <p className="mb-1 text-muted-foreground">Malware families</p>
                  <ul className="flex flex-col gap-1">
                    {caseRow.malware_families.map((mf) => (
                      <li key={mf.id} className="font-medium">
                        {mf.family_name}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </div>
          </div>

        </aside>
      </div>

      {systemSidebar ? (
        <SystemInfoSidebar
          systemId={systemSidebar.systemId}
          systemName={systemSidebar.systemName}
          caseId={orgId}
          open={true}
          onOpenChange={(open) => {
            if (!open) setSystemSidebar(null);
          }}
        />
      ) : null}

      <IdentityInfoSidebar
        organizationId={orgId}
        identityId={identitySidebarId}
        open={identitySidebarId != null}
        onOpenChange={(open) => {
          if (!open) setIdentitySidebarId(null);
        }}
      />
    </div>
  );
}

function FeedMeta({
  actor,
  verb,
  when,
}: {
  actor: "agent" | "human";
  verb: string;
  when: string;
}) {
  const Icon = actor === "agent" ? Bot : UserRound;
  return (
    <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 leading-snug">
      <span className="inline-flex items-center gap-1 text-sm font-semibold text-foreground">
        <Icon className="size-3.5 shrink-0 text-muted-foreground" />
        {actorLabel(actor)}
      </span>
      <span className="text-sm text-muted-foreground">{verb}</span>
      <span className="text-[11px] text-muted-foreground">{relativeWhen(when)}</span>
    </div>
  );
}

function HistoryFeedBlock({
  orgId,
  caseRow,
  entry,
  when,
}: {
  orgId: string;
  caseRow: InvestigationCase;
  entry: CaseHistoryEntry;
  when: string;
}) {
  const cites = hydrateCitations(entry.citations, caseRow);
  return (
    <>
      <FeedMeta
        actor={entry.actor}
        verb={`added ${entryTypeLabel(entry.entry_type)}`}
        when={when}
      />
      <div className="rounded-lg border border-border bg-card/60 px-4 py-3">
        <p className="whitespace-pre-wrap text-sm">{entry.summary}</p>
        {entry.triage_job_id ? (
          <p className="mt-2 text-[11px] text-muted-foreground">
            Triage job <code className="font-mono">{entry.triage_job_id}</code>
          </p>
        ) : null}
      </div>
      {cites.length > 0 ? (
        <div className="flex flex-col gap-1.5">
          {cites.map((c, i) => (
            <EvidenceCitationCard
              key={`${c.type}-${c.id}-${i}`}
              orgId={orgId}
              citation={c}
              caseId={caseRow.id}
              caseTitle={caseRow.title}
            />
          ))}
        </div>
      ) : null}
    </>
  );
}

function MemberFeedBlock({
  orgId,
  caseRow,
  item,
}: {
  orgId: string;
  caseRow: InvestigationCase;
  item: Extract<FeedItem, { kind: "member" }>;
}) {
  const { member, actor, at } = item;
  if (member.type === "identity") {
    const identity = caseRow.identity_refs[member.index];
    if (!identity) return null;
    return (
      <>
        <FeedMeta
          actor={actor}
          verb={`added evidence ${identity.label || "user profile"}`}
          when={at}
        />
        <IdentityEvidenceCard orgId={orgId} identity={identity} />
      </>
    );
  }
  if (member.type === "ioc") {
    const ioc = caseRow.iocs[member.index];
    if (!ioc) return null;
    return (
      <>
        <FeedMeta
          actor={actor}
          verb={`added indicator ${ioc.ioc_type}`}
          when={at}
        />
        <IocEvidenceCard orgId={orgId} ioc={ioc} />
      </>
    );
  }
  const malware = caseRow.malware_families[member.index];
  if (!malware) return null;
  return (
    <>
      <FeedMeta
        actor={actor}
        verb={`added malware family ${malware.family_name}`}
        when={at}
      />
      <MalwareEvidenceCard orgId={orgId} malware={malware} />
    </>
  );
}
