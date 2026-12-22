"use client";

import Link from "next/link";
import { Badge } from "@/components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { citationHref } from "@/forensics-ai/lib/investigation-assistant-citations";
import type { InvestigationCaseIoc } from "@/lib/investigation-cases-api";
import { defangIndicatorValue } from "@/lib/defang-network-ioc";
import { formatUTCTimestamp } from "@/lib/formatUTCTimestamp";

function sortIndicators(iocs: InvestigationCaseIoc[]): InvestigationCaseIoc[] {
  return [...iocs].sort((a, b) => {
    const typeCmp = (a.ioc_type || "").localeCompare(b.ioc_type || "");
    if (typeCmp !== 0) return typeCmp;
    return (a.value || "").localeCompare(b.value || "");
  });
}

export function CaseIndicatorsTable({
  orgId,
  iocs,
}: {
  orgId: string;
  iocs: InvestigationCaseIoc[];
}) {
  const rows = sortIndicators(iocs || []);

  if (rows.length === 0) {
    return (
      <div className="rounded-lg border border-dashed border-border px-4 py-8 text-center text-sm text-muted-foreground">
        No indicators on this case yet.
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="w-[110px]">Type</TableHead>
            <TableHead>Value</TableHead>
            <TableHead className="w-[160px]">Label</TableHead>
            <TableHead className="w-[120px]">Source</TableHead>
            <TableHead className="w-[90px] text-right">Citations</TableHead>
            <TableHead className="w-[160px]">First seen</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((ioc) => {
            const firstCite = (ioc.citations || [])[0];
            const href = firstCite ? citationHref(orgId, firstCite) : null;
            const seen =
              formatUTCTimestamp(ioc.first_seen_at || ioc.created_at) || "—";
            const displayValue = defangIndicatorValue(ioc.ioc_type, ioc.value);
            const valueCell = (
              <span className="break-all font-mono text-[13px] text-foreground">
                {displayValue}
              </span>
            );
            return (
              <TableRow key={ioc.id}>
                <TableCell>
                  <Badge variant="secondary" className="capitalize">
                    {ioc.ioc_type || "unknown"}
                  </Badge>
                </TableCell>
                <TableCell className="max-w-[420px]">
                  {href ? (
                    <Link
                      href={href}
                      className="underline-offset-2 hover:underline"
                    >
                      {valueCell}
                    </Link>
                  ) : (
                    valueCell
                  )}
                </TableCell>
                <TableCell className="text-muted-foreground">
                  {ioc.label || "—"}
                </TableCell>
                <TableCell className="capitalize text-muted-foreground">
                  {(ioc.source || "—").replace(/_/g, " ")}
                </TableCell>
                <TableCell className="text-right tabular-nums text-muted-foreground">
                  {(ioc.citations || []).length}
                </TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {seen}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
