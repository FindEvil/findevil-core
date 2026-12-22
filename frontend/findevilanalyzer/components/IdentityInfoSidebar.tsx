"use client";

import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  ExternalLink,
  Loader2,
  Server,
  Shield,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import {
  type OrganizationIdentity,
  formatAccountType,
  formatTimestamp,
  isMachineIdentity,
  parseDomainUser,
  eventSummary,
  artifactTypeFromHit,
} from "@/lib/identity";
import { getArtifactInfo } from "@/lib/artifacts";
import { apiFetch } from "@/lib/api-client";

type IdentityInfoSidebarProps = {
  organizationId: string | number;
  identityId: number | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
};

/**
 * Controlled identity detail sheet — same pattern as the Identity inventory sidebar.
 */
export function IdentityInfoSidebar({
  organizationId,
  identityId,
  open,
  onOpenChange,
}: IdentityInfoSidebarProps) {
  const router = useRouter();
  const [identity, setIdentity] = useState<OrganizationIdentity | null>(null);
  const [loading, setLoading] = useState(false);
  const [activityHits, setActivityHits] = useState<Record<string, unknown>[]>([]);
  const [activityTotal, setActivityTotal] = useState(0);
  const [activityLoading, setActivityLoading] = useState(false);
  const [expandedActivityIndex, setExpandedActivityIndex] = useState<number | null>(
    null
  );

  const loadIdentity = useCallback(async () => {
    if (!organizationId || identityId == null) {
      setIdentity(null);
      return;
    }
    setLoading(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/identities/${identityId}/`
      );
      if (!res.ok) {
        setIdentity(null);
        return;
      }
      setIdentity((await res.json()) as OrganizationIdentity);
    } catch {
      setIdentity(null);
    } finally {
      setLoading(false);
    }
  }, [organizationId, identityId]);

  const loadActivity = useCallback(async () => {
    if (!organizationId || identityId == null) {
      setActivityHits([]);
      setActivityTotal(0);
      return;
    }
    setActivityLoading(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/identities/${identityId}/activity/?size=100`
      );
      if (!res.ok) throw new Error("Failed to fetch activity");
      const data = await res.json();
      setActivityHits(data.hits ?? []);
      setActivityTotal(data.total ?? 0);
    } catch {
      setActivityHits([]);
      setActivityTotal(0);
    } finally {
      setActivityLoading(false);
    }
  }, [organizationId, identityId]);

  useEffect(() => {
    if (!open || identityId == null) {
      setIdentity(null);
      setActivityHits([]);
      setActivityTotal(0);
      setExpandedActivityIndex(null);
      return;
    }
    void loadIdentity();
    void loadActivity();
    setExpandedActivityIndex(null);
  }, [open, identityId, loadIdentity, loadActivity]);

  return (
    <Sheet open={open} onOpenChange={onOpenChange} modal={false}>
      <SheetContent
        side="right"
        showOverlay={false}
        className="flex w-full flex-col border-border bg-card p-0 text-foreground sm:max-w-xl [&>button]:right-4 [&>button]:top-4 [&>button]:text-muted-foreground [&>button]:hover:text-foreground"
      >
        {loading && !identity ? (
          <div className="flex flex-1 items-center justify-center py-16">
            <Loader2 className="size-8 animate-spin text-primary" />
          </div>
        ) : identity ? (
          <TooltipProvider>
            <SheetHeader className="border-b border-border p-6 pb-4 pt-12 text-left">
              <SheetTitle className="flex flex-wrap items-center gap-2 text-xl text-foreground">
                Identity
                {isMachineIdentity(identity) ? (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Badge variant="secondary" className="text-xs font-normal">
                        <Server className="mr-1 size-3" />
                        Machine Account
                      </Badge>
                    </TooltipTrigger>
                    <TooltipContent side="top">
                      Computer account; not a human user.
                    </TooltipContent>
                  </Tooltip>
                ) : null}
                {identity.high_privilege ? (
                  <Badge variant="destructive" className="text-xs font-normal">
                    <Shield className="mr-1 size-3" />
                    High privilege
                  </Badge>
                ) : null}
              </SheetTitle>
              <SheetDescription className="sr-only text-muted-foreground">
                Identity details and activity
              </SheetDescription>
              <div className="grid grid-cols-1 gap-2 pt-2 text-sm">
                <div>
                  <span className="text-muted-foreground">Display name:</span>{" "}
                  <span className="font-mono text-foreground">
                    {identity.display_name}
                  </span>
                </div>
                <div>
                  <span className="text-muted-foreground">SID:</span>{" "}
                  <span className="font-mono text-xs text-foreground">
                    {identity.sid?.trim() ? identity.sid : "—"}
                  </span>
                </div>
                <div>
                  <span className="text-muted-foreground">Domain:</span>{" "}
                  <span className="text-foreground">
                    {parseDomainUser(identity.display_name).domain ?? "—"}
                  </span>
                </div>
                <div>
                  <span className="text-muted-foreground">Type:</span>{" "}
                  <span className="text-foreground">
                    {formatAccountType(identity.account_type)}
                  </span>
                </div>
              </div>
              <Button
                className="mt-4 w-full sm:w-auto"
                onClick={() =>
                  router.push(
                    `/organization/${organizationId}/identity/${identity.id}`
                  )
                }
              >
                <ExternalLink className="mr-2 size-4" />
                View full profile
              </Button>
            </SheetHeader>

            <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
              <h3 className="px-6 pb-2 pt-4 text-sm font-medium text-muted-foreground">
                Recent activity
              </h3>
              <div className="flex-1 overflow-auto px-6 pb-6">
                {activityLoading ? (
                  <div className="flex justify-center py-8">
                    <Loader2 className="size-8 animate-spin text-primary" />
                  </div>
                ) : null}
                {!activityLoading && activityHits.length === 0 ? (
                  <p className="py-4 text-sm text-muted-foreground">
                    No activity records found in evidence for this identity.
                  </p>
                ) : null}
                {!activityLoading && activityHits.length > 0 ? (
                  <div className="flex flex-col gap-2">
                    <p className="pb-2 text-sm text-muted-foreground">
                      {activityTotal} event{activityTotal !== 1 ? "s" : ""}{" "}
                      (showing up to 100)
                    </p>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-sm">
                        <thead>
                          <tr className="border-b border-border text-muted-foreground">
                            <th className="py-2 pr-3 font-medium">Time</th>
                            <th className="py-2 pr-3 font-medium">Artifact</th>
                            <th className="py-2 font-medium">Summary</th>
                          </tr>
                        </thead>
                        <tbody>
                          {activityHits.map((hit, idx) => {
                            const artifact = artifactTypeFromHit(hit);
                            const info = getArtifactInfo(artifact);
                            const expanded = expandedActivityIndex === idx;
                            return (
                              <tr
                                key={idx}
                                className="cursor-pointer border-b border-border/60 hover:bg-muted/40"
                                onClick={() =>
                                  setExpandedActivityIndex(expanded ? null : idx)
                                }
                              >
                                <td className="whitespace-nowrap py-2 pr-3 align-top text-muted-foreground">
                                  {formatTimestamp(
                                    (hit["@timestamp"] as string) || null
                                  )}
                                </td>
                                <td className="py-2 pr-3 align-top">
                                  <Badge variant="outline" className="text-xs">
                                    {info.name}
                                  </Badge>
                                </td>
                                <td className="py-2 align-top text-foreground">
                                  {eventSummary(hit)}
                                  {expanded ? (
                                    <pre className="mt-2 max-h-48 overflow-auto rounded-md bg-muted/50 p-2 font-mono text-[11px] text-muted-foreground">
                                      {JSON.stringify(hit, null, 2)}
                                    </pre>
                                  ) : null}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                ) : null}
              </div>
            </div>
          </TooltipProvider>
        ) : (
          <div className="p-6 pt-12">
            <SheetHeader>
              <SheetTitle>Identity</SheetTitle>
              <SheetDescription>
                Identity details are unavailable.
              </SheetDescription>
            </SheetHeader>
          </div>
        )}
      </SheetContent>
    </Sheet>
  );
}

export default IdentityInfoSidebar;
