"use client";

import { ExternalLink, Server, UserRound } from "lucide-react";
import {
  HoverCard,
  HoverCardContent,
  HoverCardTrigger,
} from "@/components/ui/hover-card";
import { cn } from "@/lib/utils";
import {
  entityIsClickable,
  type CaseSummaryEntity,
} from "@/lib/case-summary-entities";

function virusTotalFileUrl(sha256: string): string {
  return `https://www.virustotal.com/gui/file/${sha256.toLowerCase()}/detection`;
}

export function VirusTotalBadge({
  sha256,
  label,
}: {
  sha256: string;
  label?: string;
}) {
  return (
    <a
      href={virusTotalFileUrl(sha256)}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 rounded-md border border-border bg-muted/40 px-1.5 py-0.5 align-baseline text-[12px] font-medium text-foreground underline-offset-2 hover:bg-muted hover:underline"
      title="Open on VirusTotal"
    >
      {label ?? (
        <>
          VirusTotal
          <span className="font-mono text-[10px] text-muted-foreground">
            {sha256.slice(0, 8)}…
          </span>
        </>
      )}
      <ExternalLink className="size-3 text-muted-foreground" aria-hidden />
    </a>
  );
}

function EntityHoverBody({ entity }: { entity: CaseSummaryEntity }) {
  if (entity.kind === "system" || (entity.kind === "ioc" && entity.hostname)) {
    return (
      <div className="flex flex-col gap-2">
        <div className="flex items-center gap-2">
          <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-primary/10 text-primary">
            <Server className="size-4" aria-hidden />
          </div>
          <div className="min-w-0">
            <p className="truncate text-sm font-semibold text-foreground">
              {entity.label}
            </p>
            <p className="text-[11px] text-muted-foreground">
              {entity.systemId != null ? "System" : "Host"}
            </p>
          </div>
        </div>
        <dl className="grid gap-1.5 text-xs text-muted-foreground">
          {entity.hostname ? (
            <div className="flex justify-between gap-2">
              <dt>Hostname</dt>
              <dd className="truncate text-foreground" title={entity.hostname}>
                {entity.hostname}
              </dd>
            </div>
          ) : null}
          {entity.os ? (
            <div className="flex justify-between gap-2">
              <dt>OS</dt>
              <dd className="text-foreground">{entity.os}</dd>
            </div>
          ) : null}
          {entity.ipAddress ? (
            <div className="flex justify-between gap-2">
              <dt>IP</dt>
              <dd className="font-mono text-foreground">{entity.ipAddress}</dd>
            </div>
          ) : null}
          {entity.domain ? (
            <div className="flex justify-between gap-2">
              <dt>Domain</dt>
              <dd className="text-foreground">{entity.domain}</dd>
            </div>
          ) : null}
          {entity.status ? (
            <div className="flex justify-between gap-2">
              <dt>Status</dt>
              <dd className="text-foreground">{entity.status}</dd>
            </div>
          ) : null}
        </dl>
        {entity.systemId != null ? (
          <p className="text-[11px] text-muted-foreground">Click to open system details</p>
        ) : null}
      </div>
    );
  }

  if (entity.kind === "identity" || entity.kind === "account") {
    return (
      <div className="flex flex-col gap-2">
        <div className="flex items-center gap-2">
          <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-primary/10 text-primary">
            <UserRound className="size-4" aria-hidden />
          </div>
          <div className="min-w-0">
            <p className="truncate font-mono text-sm font-semibold text-foreground">
              {entity.label}
            </p>
            <p className="text-[11px] text-muted-foreground">
              {entity.identityId != null ? "Identity" : "Account"}
            </p>
          </div>
        </div>
        <dl className="grid gap-1.5 text-xs text-muted-foreground">
          {entity.sid ? (
            <div className="flex flex-col gap-0.5">
              <dt>SID</dt>
              <dd className="break-all font-mono text-foreground">{entity.sid}</dd>
            </div>
          ) : null}
          {entity.identityId != null ? (
            <div className="flex justify-between gap-2">
              <dt>Identity ID</dt>
              <dd className="font-mono text-foreground">{entity.identityId}</dd>
            </div>
          ) : null}
        </dl>
        {entity.identityId != null ? (
          <p className="text-[11px] text-muted-foreground">
            Click to open identity details
          </p>
        ) : (
          <p className="text-[11px] text-muted-foreground">
            Account mentioned in case summary
          </p>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-2">
      <p className="text-sm font-semibold text-foreground">{entity.label}</p>
      <dl className="grid gap-1.5 text-xs text-muted-foreground">
        {entity.iocType ? (
          <div className="flex justify-between gap-2">
            <dt>Type</dt>
            <dd className="capitalize text-foreground">{entity.iocType}</dd>
          </div>
        ) : null}
        {entity.iocValue ? (
          <div className="flex flex-col gap-0.5">
            <dt>Value</dt>
            <dd className="break-all font-mono text-foreground">{entity.iocValue}</dd>
          </div>
        ) : null}
      </dl>
    </div>
  );
}

function badgeClasses(entity: CaseSummaryEntity, clickable: boolean): string {
  const tone =
    entity.kind === "system"
      ? "border-border bg-muted/50 text-foreground"
      : entity.kind === "identity" || entity.kind === "account"
        ? "border-primary/25 bg-primary/10 text-primary"
        : "border-border bg-muted/40 text-foreground";
  return cn(
    "inline-flex max-w-full items-center gap-1 rounded-md border px-1.5 py-0.5 align-baseline text-[12px] font-medium",
    tone,
    clickable && "cursor-pointer hover:bg-muted",
    !clickable && "cursor-default"
  );
}

export function CaseEntityBadge({
  entity,
  displayText,
  onOpen,
}: {
  entity: CaseSummaryEntity;
  displayText?: string;
  onOpen?: (entity: CaseSummaryEntity) => void;
}) {
  const clickable = entityIsClickable(entity) && Boolean(onOpen);
  const text = displayText || entity.label;
  const Icon =
    entity.kind === "system" || (entity.kind === "ioc" && entity.hostname)
      ? Server
      : entity.kind === "identity" || entity.kind === "account"
        ? UserRound
        : null;

  return (
    <HoverCard openDelay={200} closeDelay={100}>
      <HoverCardTrigger asChild>
        <button
          type="button"
          className={badgeClasses(entity, clickable)}
          onClick={() => {
            if (clickable) onOpen?.(entity);
          }}
          aria-label={
            clickable
              ? `Open details for ${entity.label}`
              : `Indicator ${entity.label}`
          }
        >
          {Icon ? <Icon className="size-3 shrink-0 opacity-80" aria-hidden /> : null}
          <span className="truncate font-mono">{text}</span>
        </button>
      </HoverCardTrigger>
      <HoverCardContent
        side="top"
        align="start"
        className="w-72 border-border bg-popover p-3 text-popover-foreground shadow-md"
      >
        <EntityHoverBody entity={entity} />
      </HoverCardContent>
    </HoverCard>
  );
}
