"use client";

import type { ReactNode } from "react";
import Link from "next/link";
import {
  Bug,
  ExternalLink,
  FileSearch,
  Globe,
  Hash,
  Network,
  Server,
  ShieldAlert,
  User,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  citationHref,
  forensicEvidenceTitle,
  prettyCitationIndex,
  shortCitationId,
} from "@/forensics-ai/lib/investigation-assistant-citations";
import type { Citation } from "@/forensics-ai/lib/investigation-assistant-api";
import { useInvestigationAssistantOptional } from "@/forensics-ai/contexts/InvestigationAssistantContext";
import { selectionForCaseEvidence } from "@/forensics-ai/lib/investigation-assistant-selection";
import type {
  CaseIdentityRef,
  InvestigationCaseIoc,
  MalwareFamilyAttribution,
} from "@/lib/investigation-cases-api";
import { defangIndicatorValue } from "@/lib/defang-network-ioc";
import { formatUTCTimestamp } from "@/lib/formatUTCTimestamp";
import { cn } from "@/lib/utils";

function CardShell({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "rounded-lg border border-border bg-card/80 p-3 shadow-sm",
        className
      )}
    >
      {children}
    </div>
  );
}

function iocIcon(type: string) {
  const t = type.toLowerCase();
  if (t.includes("ip")) return Network;
  if (t.includes("domain") || t.includes("host") || t.includes("url")) return Globe;
  if (t.includes("hash") || t.includes("sha") || t.includes("md5")) return Hash;
  if (t.includes("user") || t.includes("email")) return User;
  return ShieldAlert;
}

export function EvidenceCitationCard({
  orgId,
  citation,
  caseId,
  caseTitle,
}: {
  orgId: string;
  citation: Citation;
  /** When set, shows Ask so the assistant receives this evidence + case. */
  caseId?: string;
  caseTitle?: string;
}) {
  const assistant = useInvestigationAssistantOptional();
  const href = citationHref(orgId, citation);
  const isDocument = citation.type === "document";
  const source = isDocument
    ? prettyCitationIndex(citation.index)
    : citation.type.replace(/_/g, " ");
  const title = isDocument
    ? forensicEvidenceTitle(citation)
    : citation.label || `${citation.type}:${shortCitationId(citation.id)}`;

  const canAsk =
    Boolean(caseId) &&
    Boolean(assistant?.status?.enabled) &&
    !assistant?.statusLoading;

  const isEvtx =
    isDocument &&
    Boolean(citation.index) &&
    /evtx/i.test(String(citation.index));

  const metaRows: { label: string; value: string }[] = [];
  if (isEvtx || citation.event_code) {
    if (citation.event_code) {
      metaRows.push({ label: "Event ID", value: String(citation.event_code) });
    }
    if (citation.channel) {
      metaRows.push({ label: "Channel", value: citation.channel });
    }
  }
  if (citation.system_name || citation.hostname) {
    metaRows.push({
      label: "System",
      value: citation.system_name || citation.hostname || "",
    });
  }
  if (citation.os_display_name) metaRows.push({ label: "OS", value: citation.os_display_name });
  if (citation.domain) metaRows.push({ label: "Domain", value: citation.domain });
  if (citation.level) metaRows.push({ label: "Level", value: citation.level });
  if (citation.time) {
    metaRows.push({
      label: "Time",
      value: formatUTCTimestamp(citation.time) || citation.time,
    });
  }  if (citation.status) metaRows.push({ label: "Status", value: citation.status });
  if (isDocument && citation.index) {
    metaRows.push({ label: "Index", value: citation.index });
  }

  const Icon =
    citation.type === "identity"
      ? User
      : citation.type === "system"
        ? Server
        : citation.type === "finding"
          ? ShieldAlert
          : FileSearch;

  return (
    <CardShell className="flex flex-col gap-2.5">
      <div className="flex items-start justify-between gap-2.5">
        <div className="flex min-w-0 items-start gap-2.5">
          <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted">
            <Icon className="size-3.5 text-muted-foreground" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                {isDocument ? "Forensic evidence" : source}
              </p>
              <div className="flex flex-wrap items-center gap-1.5">
                {href ? (
                  <Button
                    asChild
                    size="sm"
                    variant="outline"
                    className="h-6 px-2 text-[11px] gap-1"
                  >
                    <Link href={href} target="_blank" rel="noopener noreferrer">
                      <ExternalLink className="size-3" />
                      Query
                    </Link>
                  </Button>
                ) : null}
                {canAsk && caseId ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    className="h-6 px-2 text-[11px]"
                    onClick={() =>
                      assistant?.openAssistant(
                        selectionForCaseEvidence({
                          caseId,
                          caseTitle,
                          citation,
                        })
                      )
                    }
                  >
                    Ask
                  </Button>
                ) : null}
              </div>
            </div>
            <p className="break-words text-sm font-semibold text-foreground">{title}</p>
            <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
              {shortCitationId(citation.id)}
            </p>
          </div>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1">
          <Badge variant="secondary" className="capitalize">
            {source}
          </Badge>
          {isDocument ? (
            <span className="text-[10px] text-muted-foreground">Artifact</span>
          ) : (
            <Badge variant="outline" className="capitalize">
              {citation.type}
            </Badge>
          )}
        </div>
      </div>
      {metaRows.length > 0 ? (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-3">
          {metaRows.map((row) => (
            <div key={row.label} className="min-w-0">
              <dt className="text-muted-foreground">{row.label}</dt>
              <dd className="truncate font-medium text-foreground">{row.value}</dd>
            </div>
          ))}
        </dl>
      ) : null}
      {isDocument && !citation.index ? (
        <p className="text-[11px] text-amber-700 dark:text-amber-400">
          Forensic source index not recorded — open the document to confirm artifact type.
        </p>
      ) : null}
    </CardShell>
  );
}

export function IdentityEvidenceCard({
  orgId,
  identity,
}: {
  orgId: string;
  identity: CaseIdentityRef;
}) {
  const href = `/organization/${orgId}/identity/${identity.identity_id}`;
  const citationCount = (identity.citations || []).length;
  return (
    <Link href={href} className="block transition-opacity hover:opacity-90">
      <CardShell className="flex flex-col gap-2.5">
        <div className="flex items-start gap-2.5">
          <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted">
            <User className="size-3.5 text-muted-foreground" />
          </div>
          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <p className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                User profile
              </p>
              <Badge variant="secondary" className="h-5 px-1.5 text-[10px]">
                Identity
              </Badge>
            </div>
            <p className="text-sm font-semibold leading-snug text-foreground">
              {identity.label || `Identity ${identity.identity_id}`}
            </p>
            {identity.sid ? (
              <p className="break-all font-mono text-[11px] leading-snug text-muted-foreground">
                SID {identity.sid}
              </p>
            ) : (
              <p className="text-[11px] leading-snug text-muted-foreground">
                Identity ID {identity.identity_id}
              </p>
            )}
          </div>
        </div>
        {citationCount > 0 ? (
          <p className="border-t border-border/70 pt-2 text-[11px] leading-none text-muted-foreground">
            {citationCount} supporting citation
            {citationCount === 1 ? "" : "s"}
          </p>
        ) : null}
      </CardShell>
    </Link>
  );
}

export function IocEvidenceCard({
  orgId,
  ioc,
}: {
  orgId: string;
  ioc: InvestigationCaseIoc;
}) {
  const Icon = iocIcon(ioc.ioc_type);
  const firstCite = (ioc.citations || [])[0];
  const href = firstCite ? citationHref(orgId, firstCite) : null;

  const citationCount = (ioc.citations || []).length;
  const inner = (
    <CardShell className="flex flex-col gap-2.5">
      <div className="flex items-start gap-2.5">
        <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted">
          <Icon className="size-3.5 text-muted-foreground" />
        </div>
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <p className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
              Indicator · {ioc.ioc_type}
            </p>
            <Badge variant="outline" className="h-5 px-1.5 text-[10px] capitalize">
              {ioc.source?.replace(/_/g, " ") || "ioc"}
            </Badge>
          </div>
          <p className="break-all font-mono text-sm font-semibold leading-snug text-foreground">
            {defangIndicatorValue(ioc.ioc_type, ioc.value)}
          </p>
          {ioc.label ? (
            <p className="text-xs leading-snug text-muted-foreground">{ioc.label}</p>
          ) : null}
        </div>
      </div>
      {citationCount > 0 ? (
        <p className="border-t border-border/70 pt-2 text-[11px] leading-none text-muted-foreground">
          {citationCount} citation{citationCount === 1 ? "" : "s"}
        </p>
      ) : null}
    </CardShell>
  );

  if (!href) return inner;
  return (
    <Link href={href} className="block transition-opacity hover:opacity-90">
      {inner}
    </Link>
  );
}

export function MalwareEvidenceCard({
  orgId,
  malware,
}: {
  orgId: string;
  malware: MalwareFamilyAttribution;
}) {
  const firstCite = (malware.citations || [])[0];
  const href = firstCite ? citationHref(orgId, firstCite) : null;
  const inner = (
    <CardShell className="flex flex-col gap-2.5">
      <div className="flex items-start gap-2.5">
        <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted">
          <Bug className="size-3.5 text-muted-foreground" />
        </div>
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <p className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
              Malware family
            </p>
            <Badge variant="destructive" className="h-5 px-1.5 text-[10px]">
              Malware
            </Badge>
          </div>
          <p className="text-sm font-semibold leading-snug text-foreground">
            {malware.family_name}
          </p>
          <p className="text-[11px] leading-snug text-muted-foreground">
            Attribution only — this product does not execute or detonate malware.
          </p>
        </div>
      </div>
    </CardShell>
  );
  if (!href) return inner;
  return (
    <Link href={href} className="block transition-opacity hover:opacity-90">
      {inner}
    </Link>
  );
}
