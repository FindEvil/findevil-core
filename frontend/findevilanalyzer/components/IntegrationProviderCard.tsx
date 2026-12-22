"use client";

/**
 * Integration tile style guide (settings / setup)
 * ------------------------------------------------
 * Use `IntegrationProviderCard` for every provider tile (EDR, OSINT, cloud storage).
 * Do not invent per-provider card chrome.
 *
 * Layout
 * - Section: small heading (`text-sm font-medium`) + muted description + grid
 * - Grid: `grid gap-4 md:grid-cols-2 lg:grid-cols-3`
 * - No outer Card wrapping an entire section (only the provider tiles are Cards)
 *
 * Status badge (one of)
 * - Configured → Badge default + Check icon (connected / saved)
 * - Not connected → Badge secondary
 * - Coming soon → Badge secondary
 * - Loading → Badge secondary with "…"
 *
 * Action button (always visible in footer)
 * - Configured → `variant="outline" size="sm"` label "Manage" (no leading icon)
 * - Available, not configured → `variant="default" size="sm"` label from `idleActionLabel`
 *   ("Connect" for EDR/OSINT, "Set up" for storage)
 * - Unavailable → `variant="secondary" size="sm"` disabled "Coming soon"
 *
 * Card chrome
 * - Icon: size-10 muted rounded box
 * - Title: CardTitle text-base
 * - Optional description: CardDescription under header
 * - Whole card may be clickable; button must stopPropagation
 */

import type { ComponentType, ReactNode } from "react";
import { Check } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { cn } from "@/lib/utils";

export type IntegrationTileStatus =
  | "loading"
  | "configured"
  | "not_connected"
  | "unavailable";

export function IntegrationProviderCard({
  name,
  description,
  icon: Icon,
  status,
  idleActionLabel = "Connect",
  onAction,
  className,
}: {
  name: string;
  description?: string;
  icon: ComponentType<{ className?: string }>;
  status: IntegrationTileStatus;
  /** Label when not yet configured (Connect / Set up). */
  idleActionLabel?: string;
  onAction: () => void;
  className?: string;
}) {
  const configured = status === "configured";
  const unavailable = status === "unavailable";
  const interactive = !unavailable;

  let badge: ReactNode;
  if (status === "loading") {
    badge = (
      <Badge variant="secondary" className="w-fit shrink-0 whitespace-nowrap text-xs">
        …
      </Badge>
    );
  } else if (configured) {
    badge = (
      <Badge variant="default" className="w-fit shrink-0 whitespace-nowrap text-xs">
        <Check className="mr-1 size-3" />
        Configured
      </Badge>
    );
  } else if (unavailable) {
    badge = (
      <Badge variant="secondary" className="w-fit shrink-0 whitespace-nowrap text-xs">
        Coming soon
      </Badge>
    );
  } else {
    badge = (
      <Badge variant="secondary" className="w-fit shrink-0 whitespace-nowrap text-xs">
        Not connected
      </Badge>
    );
  }

  const actionLabel = configured
    ? "Manage"
    : unavailable
      ? "Coming soon"
      : idleActionLabel;

  return (
    <Card
      className={cn(
        "flex h-full flex-col transition-all",
        interactive &&
          "cursor-pointer hover:border-primary/50 hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
        configured && "border-primary/60 bg-primary/[0.04]",
        unavailable && "bg-muted/10 opacity-75",
        className
      )}
      role={interactive ? "button" : undefined}
      tabIndex={interactive ? 0 : undefined}
      onClick={interactive ? onAction : undefined}
      onKeyDown={
        interactive
          ? (e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onAction();
              }
            }
          : undefined
      }
    >
      <CardHeader className="p-5 pb-2">
        <div className="flex items-center justify-between gap-3">
          <div className="flex size-10 shrink-0 items-center justify-center rounded-xl border border-border/60 bg-background/60 text-muted-foreground shadow-sm">
            <Icon className="size-5" />
          </div>
          {badge}
        </div>
        <CardTitle className="mt-3 text-base font-semibold leading-snug tracking-tight">
          {name}
        </CardTitle>
      </CardHeader>
      {description ? (
        <CardContent className="flex-1 px-5 pb-4 pt-0">
          <CardDescription className="text-sm leading-relaxed">
            {description}
          </CardDescription>
        </CardContent>
      ) : null}
      <CardFooter className="mt-auto px-5 pb-5 pt-0">
        <Button
          type="button"
          size="sm"
          variant={configured ? "outline" : unavailable ? "secondary" : "default"}
          disabled={unavailable}
          onClick={(e) => {
            e.stopPropagation();
            if (!unavailable) onAction();
          }}
        >
          {actionLabel}
        </Button>
      </CardFooter>
    </Card>
  );
}

/** Shared section wrapper for EDR / OSINT / Cloud storage on settings. */
export function IntegrationSection({
  title,
  description,
  gridClassName = "grid gap-4 md:grid-cols-2 lg:grid-cols-3",
  children,
}: {
  title: string;
  description: string;
  gridClassName?: string;
  children: ReactNode;
}) {
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-1">
        <h3 className="text-sm font-medium">{title}</h3>
        <p className="text-sm text-muted-foreground">{description}</p>
      </div>
      <div className={gridClassName}>{children}</div>
    </div>
  );
}
