"use client";

import { HardDrive } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { cn } from "@/lib/utils";
import {
  clampStoragePercent,
  formatStorageQuotaLabel,
  hasStorageQuota,
  resolveStorageUsageLevel,
} from "@/lib/storage-quota";

export interface OrganizationStorageUsageCardProps {
  usedBytes?: number;
  limitBytes?: number;
  usedPercent?: number;
  storageBackendMode?: "platform" | "customer";
  variant?: "full" | "compact" | "kpi";
  className?: string;
}

function usageDescription(storageBackendMode?: "platform" | "customer"): string {
  if (storageBackendMode === "customer") {
    return "Evidence ingested through Find Evil Core counts toward your plan limit. Your configured cloud bucket is managed separately.";
  }
  return "Evidence stored on platform storage counts toward your plan limit.";
}

export function OrganizationStorageUsageCard({
  usedBytes = 0,
  limitBytes,
  usedPercent,
  storageBackendMode,
  variant = "full",
  className,
}: OrganizationStorageUsageCardProps) {
  if (!hasStorageQuota(limitBytes)) {
    return null;
  }

  const limit = limitBytes as number;
  const used = usedBytes ?? 0;
  const percent = clampStoragePercent(
    usedPercent ?? (limit > 0 ? (used / limit) * 100 : 0)
  );
  const level = resolveStorageUsageLevel(percent);
  const progressClass =
    level === "critical"
      ? "[&>div]:bg-destructive"
      : level === "warning"
        ? "[&>div]:bg-amber-500"
        : undefined;
  const percentClass =
    level === "critical"
      ? "text-destructive"
      : level === "warning"
        ? "text-amber-600 dark:text-amber-400"
        : "text-muted-foreground";

  if (variant === "kpi") {
    return (
      <div
        className={cn(
          "flex flex-col justify-between rounded-xl border border-border bg-card px-4 py-3.5",
          className
        )}
      >
        <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
          <span>Storage</span>
          <HardDrive className="h-4 w-4 text-muted-foreground/70" />
        </div>
        <div className="mt-1.5 flex items-baseline justify-between gap-2">
          <p
            className={cn(
              "text-2xl font-semibold tabular-nums",
              level === "normal" ? "text-foreground" : percentClass
            )}
          >
            {percent.toFixed(1)}%
          </p>
          <span className="truncate text-xs tabular-nums text-muted-foreground">
            {formatStorageQuotaLabel(used, limit)}
          </span>
        </div>
        <Progress value={percent} className={cn("mt-2 h-1.5", progressClass)} />
      </div>
    );
  }

  if (variant === "compact") {
    return (
      <Card className={cn("bg-card border-border", className)}>
        <CardHeader className="border-b border-border pb-3">
          <CardTitle className="flex items-center gap-2 text-lg font-semibold">
            <HardDrive className="h-5 w-5 text-primary" />
            Storage usage
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 pt-4">
          <div className="flex items-baseline justify-between gap-2">
            <p className="text-sm text-muted-foreground">Plan usage</p>
            <p className={cn("text-sm font-medium tabular-nums", percentClass)}>
              {percent.toFixed(1)}%
            </p>
          </div>
          <Progress value={percent} className={cn("h-2", progressClass)} />
          <p className="text-xs text-muted-foreground">
            {formatStorageQuotaLabel(used, limit)}
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className={cn("bg-card border-border", className)}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-lg font-semibold">
          <HardDrive className="h-5 w-5 text-primary" />
          Storage usage
        </CardTitle>
        <CardDescription>{usageDescription(storageBackendMode)}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <p className="text-2xl font-semibold tabular-nums text-foreground">
            {formatStorageQuotaLabel(used, limit)}
          </p>
          <p className={cn("text-sm font-medium tabular-nums", percentClass)}>
            {percent.toFixed(1)}% used
          </p>
        </div>
        <Progress value={percent} className={cn("h-2.5", progressClass)} />
        {level === "critical" ? (
          <p className="text-sm text-destructive">
            You are near your storage limit. Contact support to increase your plan.
          </p>
        ) : level === "warning" ? (
          <p className="text-sm text-amber-600 dark:text-amber-400">
            You are approaching your storage limit.
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
