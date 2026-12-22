"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Settings } from "lucide-react";
import { cn } from "@/lib/utils";
import { ORG_MODULES } from "@/config/org-modules";
import {
  SidebarGroup,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { getInvestigationAssistantStatus } from "@/forensics-ai/lib/investigation-assistant-api";
import { isCasesUiEnabled } from "@/lib/investigation-cases-api";
import { subscribeInvestigationAssistantStatus } from "@/lib/shared-api-cache";

interface OrgSidebarNavProps {
  orgId: string;
  activeModuleId: string | null;
  isExpanded: boolean;
}

export function OrgSidebarNav({
  orgId,
  activeModuleId,
  isExpanded,
}: OrgSidebarNavProps) {
  const { state } = useSidebar();
  const pathname = usePathname() ?? "";
  // AppSidebar sits outside InvestigationAssistantProvider — fetch status here.
  // Optimistic true so Cases appears while status loads (AI-enabled orgs).
  const [casesEnabled, setCasesEnabled] = useState(true);

  useEffect(() => {
    let cancelled = false;
    const unsubscribe = subscribeInvestigationAssistantStatus(orgId, (status) => {
      if (!cancelled) setCasesEnabled(isCasesUiEnabled(status));
    });
    void (async () => {
      try {
        const status = await getInvestigationAssistantStatus(orgId);
        if (!cancelled) setCasesEnabled(isCasesUiEnabled(status));
      } catch {
        // Keep visible; page handles 403 disabled state.
        if (!cancelled) setCasesEnabled(true);
      }
    })();
    return () => {
      cancelled = true;
      unsubscribe();
    };
  }, [orgId]);

  const investigateModules = ORG_MODULES.filter((m) => {
    if (m.group !== "overview" && m.group !== "investigate") return false;
    if (m.id === "investigation-cases" && !casesEnabled) return false;
    return true;
  }).sort((a, b) => a.order - b.order);

  const assetModules = ORG_MODULES.filter((m) => m.group === "assets").sort(
    (a, b) => a.order - b.order
  );

  const sections = [
    { id: "investigate", label: "Investigate", modules: investigateModules },
    { id: "assets", label: "Assets", modules: assetModules },
  ].filter((section) => section.modules.length > 0);

  const settingsHref = `/organization/${orgId}/settings`;
  const isSettingsActive =
    pathname === settingsHref || pathname.startsWith(`${settingsHref}/`);

  const labelFadeClass = cn(
    "whitespace-nowrap transition-opacity duration-150",
    !isExpanded && "pointer-events-none opacity-0"
  );

  return (
    <>
      {sections.map(({ id, label, modules }) => (
        <SidebarGroup key={id} className="px-2 py-1.5">
          <SidebarGroupLabel className="h-6 text-[11px] uppercase tracking-wider text-sidebar-foreground/60">
            {label}
          </SidebarGroupLabel>
          <SidebarMenu className="gap-0.5">
            {modules.map((mod) => {
              const Icon = mod.icon;
              const isActive = activeModuleId === mod.id;
              return (
                <SidebarMenuItem key={mod.id}>
                  <SidebarMenuButton
                    asChild
                    isActive={isActive}
                    tooltip={state === "collapsed" ? mod.label : undefined}
                    className={cn(
                      "h-8 gap-2.5",
                      isActive && "font-medium"
                    )}
                  >
                    <Link href={mod.href(orgId)}>
                      <Icon className="size-[1.05rem] shrink-0" />
                      <span
                        className={cn(
                          "flex min-w-0 items-center gap-2 truncate",
                          labelFadeClass
                        )}
                      >
                        {mod.label}
                        {mod.badge && (
                          <span className="text-[10px] uppercase tracking-wide text-muted-foreground">
                            {mod.badge}
                          </span>
                        )}
                      </span>
                    </Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              );
            })}
          </SidebarMenu>
        </SidebarGroup>
      ))}

      <SidebarGroup className="px-2 py-1.5">
        <SidebarGroupLabel className="h-6 text-[11px] uppercase tracking-wider text-sidebar-foreground/60">
          Workspace
        </SidebarGroupLabel>
        <SidebarMenu className="gap-0.5">
          <SidebarMenuItem>
            <SidebarMenuButton
              asChild
              isActive={isSettingsActive}
              tooltip={state === "collapsed" ? "Org Settings" : undefined}
              className={cn("h-8 gap-2.5", isSettingsActive && "font-medium")}
            >
              <Link href={settingsHref}>
                <Settings className="size-[1.05rem] shrink-0" />
                <span className={labelFadeClass}>Org Settings</span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarGroup>
    </>
  );
}
