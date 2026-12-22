"use client";

import Link from "next/link";
import { caseDetailHref } from "@/lib/investigation-cases-api";
import { cn } from "@/lib/utils";

export function InvestigationCaseCard({
  orgId,
  caseId,
  title,
  className,
}: {
  orgId: string;
  caseId: string;
  title?: string;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "rounded-md border border-border bg-muted/30 px-3 py-2 text-sm",
        className
      )}
    >
      <p className="text-xs font-medium text-muted-foreground">Investigation case</p>
      <Link
        href={caseDetailHref(orgId, caseId)}
        className="font-medium text-foreground hover:underline"
      >
        {title || caseId}
      </Link>
    </div>
  );
}
