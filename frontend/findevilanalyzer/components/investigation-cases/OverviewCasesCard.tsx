"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Briefcase, ChevronRight } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useInvestigationAssistantOptional } from "@/forensics-ai/contexts/InvestigationAssistantContext";
import { cn } from "@/lib/utils";
import {
  casesListHref,
  caseDetailHref,
  isCasesUiEnabled,
  listInvestigationCases,
  type InvestigationCase,
  InvestigationCasesApiError,
} from "@/lib/investigation-cases-api";

function getCaseSeverityClasses(severity?: string | null): string {
  switch ((severity ?? "").trim().toLowerCase()) {
    case "critical":
      return "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30";
    case "high":
      return "bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30";
    case "medium":
      return "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30";
    case "low":
      return "bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/30";
    default:
      return "bg-muted/60 text-muted-foreground border-border";
  }
}

export function OverviewCasesCard({
  orgId,
  previewLimit = 5,
  onSummaryChange,
}: {
  orgId: string;
  previewLimit?: number;
  onSummaryChange?: (summary: {
    total: number;
    enabled: boolean;
    loading: boolean;
  }) => void;
}) {
  const assistant = useInvestigationAssistantOptional();
  const enabled = isCasesUiEnabled(assistant?.status);
  const statusLoading = Boolean(assistant?.statusLoading);
  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const onSummaryChangeRef = useRef(onSummaryChange);
  onSummaryChangeRef.current = onSummaryChange;

  useEffect(() => {
    onSummaryChangeRef.current?.({
      total,
      enabled,
      loading: statusLoading || loading,
    });
  }, [total, enabled, statusLoading, loading]);

  const load = useCallback(async () => {
    if (!enabled) {
      setLoading(false);
      setCases([]);
      setTotal(0);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await listInvestigationCases(orgId, {
        status: "open",
        page_size: previewLimit,
      });
      setCases(data.results);
      setTotal(data.total);
    } catch (e) {
      if (e instanceof InvestigationCasesApiError) {
        if (e.code === "investigation_ai_disabled" || e.status === 403) {
          setError(null);
          setCases([]);
        } else {
          setError(e.message);
        }
      } else {
        setError("Failed to load cases");
      }
    } finally {
      setLoading(false);
    }
  }, [orgId, enabled, previewLimit]);

  useEffect(() => {
    void load();
  }, [load]);

  if (statusLoading) {
    return (
      <section className="overflow-hidden rounded-xl border border-border bg-card">
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <div className="flex items-center gap-2">
            <Briefcase className="h-4 w-4 text-primary" />
            <h2 className="text-sm font-semibold text-foreground">Cases</h2>
          </div>
        </div>
        <div className="space-y-2.5 p-4">
          <Skeleton className="h-4 w-3/4" />
          <Skeleton className="h-4 w-1/2" />
        </div>
      </section>
    );
  }

  if (!enabled) {
    return (
      <section className="overflow-hidden rounded-xl border border-border bg-card">
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <div className="flex items-center gap-2">
            <Briefcase className="h-4 w-4 text-primary" />
            <h2 className="text-sm font-semibold text-foreground">Cases</h2>
          </div>
          <Button
            asChild
            variant="ghost"
            size="sm"
            className="h-7 gap-1 text-xs text-muted-foreground hover:text-foreground"
          >
            <Link href={`/organization/${orgId}/settings`}>
              Settings
              <ChevronRight className="h-3.5 w-3.5" />
            </Link>
          </Button>
        </div>
        <div className="space-y-1.5 px-4 py-5">
          <p className="text-sm text-muted-foreground">
            Investigation AI is not enabled.
          </p>
          <p className="text-xs text-muted-foreground">
            Enable it in{" "}
            <Link
              href={`/organization/${orgId}/settings`}
              className="font-medium text-primary underline-offset-2 hover:underline"
            >
              organization settings
            </Link>{" "}
            to track durable breach cases.
          </p>
        </div>
      </section>
    );
  }

  return (
    <section className="overflow-hidden rounded-xl border border-border bg-card">
      <div className="flex items-center justify-between border-b border-border px-4 py-3">
        <div className="flex items-center gap-2">
          <Briefcase className="h-4 w-4 text-primary" />
          <h2 className="text-sm font-semibold text-foreground">Cases</h2>
          {!loading && !error && (
            <Badge
              variant="outline"
              className="h-5 border-border bg-muted/60 px-1.5 text-xs font-medium tabular-nums text-foreground/85"
            >
              {total}
            </Badge>
          )}
        </div>
        <Button
          asChild
          variant="ghost"
          size="sm"
          className="h-7 gap-1 text-xs text-muted-foreground hover:text-foreground"
        >
          <Link href={casesListHref(orgId)}>
            View all
            <ChevronRight className="h-3.5 w-3.5" />
          </Link>
        </Button>
      </div>

      {loading ? (
        <div className="space-y-2.5 p-4">
          <Skeleton className="h-10 w-full rounded-md" />
          <Skeleton className="h-10 w-full rounded-md" />
        </div>
      ) : error ? (
        <p className="p-4 text-sm text-destructive">{error}</p>
      ) : cases.length === 0 ? (
        <div className="px-4 py-6">
          <p className="text-sm text-muted-foreground">
            No open investigation cases yet.
          </p>
          <Button
            asChild
            variant="link"
            size="sm"
            className="mt-1 h-auto px-0 text-xs"
          >
            <Link href={casesListHref(orgId)}>Create a case</Link>
          </Button>
        </div>
      ) : (
        <ul className="divide-y divide-border">
          {cases.map((c) => {
            const iocCount = c.iocs?.length ?? 0;
            return (
              <li key={c.id}>
                <Link
                  href={caseDetailHref(orgId, c.id)}
                  className="block px-4 py-3 transition-colors hover:bg-accent/40 focus-visible:bg-accent/40 focus-visible:outline-none"
                >
                  <p className="truncate text-sm font-medium text-foreground">
                    {c.title}
                  </p>
                  <div className="mt-1.5 flex flex-wrap items-center gap-2">
                    <Badge
                      variant="outline"
                      className={cn(
                        "capitalize font-medium",
                        getCaseSeverityClasses(c.severity)
                      )}
                    >
                      {c.severity}
                    </Badge>
                    <span className="text-xs capitalize text-muted-foreground">
                      {c.source.replace(/_/g, " ")}
                    </span>
                    <span className="text-xs tabular-nums text-muted-foreground">
                      · {iocCount} {iocCount === 1 ? "IOC" : "IOCs"}
                    </span>
                  </div>
                </Link>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
