"use client";

import * as React from "react";
import { Building2, Check } from "lucide-react";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { CaretSortIcon, PlusIcon } from "@radix-ui/react-icons";
import { cn } from "@/lib/utils";
import { usePathname, useRouter } from "next/navigation";
import { fetchOrganizationsShared } from "@/lib/shared-api-cache";
import type { Organization } from "@/types/Organization";
import { useOrganizationContext } from "@/contexts/OrganizationContext";
import {
  getModuleById,
  resolveActiveModuleId,
} from "@/config/org-modules";
import { getOrgIcon } from "@/lib/org-icons";

const ACTIVE_ORG_KEY = "findevil-active-organization";
const LEGACY_ACTIVE_CASE_KEY = "findevil-active-case";

interface OrganizationSwitcherProps {
  isExpanded: boolean;
  orgId?: string | null;
  inOrgMode?: boolean;
}

export function OrganizationSwitcher({
  isExpanded,
  orgId,
  inOrgMode = false,
}: OrganizationSwitcherProps) {
  const { isMobile } = useSidebar();
  const [organizations, setOrganizations] = React.useState<Organization[]>([]);
  const [activeOrganization, setActiveOrganization] =
    React.useState<Organization | null>(null);
  const [loading, setLoading] = React.useState(true);
  const router = useRouter();
  const pathname = usePathname() ?? "";
  const { setActiveOrganization: setContextOrganization } =
    useOrganizationContext();

  const setContextRef = React.useRef(setContextOrganization);
  setContextRef.current = setContextOrganization;

  React.useEffect(() => {
    let cancelled = false;

    async function fetchOrganizations() {
      try {
        const data = await fetchOrganizationsShared();
        if (cancelled) return;

        setOrganizations(data);

        const savedStr =
          localStorage.getItem(ACTIVE_ORG_KEY) ??
          localStorage.getItem(LEGACY_ACTIVE_CASE_KEY);
        if (savedStr) {
          const saved = JSON.parse(savedStr) as { id?: number };
          const existing = data.find((o) => o.id === saved.id);
          if (existing) {
            setActiveOrganization(existing);
            setContextRef.current(existing);
            return;
          }
        }

        if (data.length > 0) {
          const first = data[0];
          setActiveOrganization(first);
          setContextRef.current(first);
          localStorage.setItem(ACTIVE_ORG_KEY, JSON.stringify(first));
          localStorage.removeItem(LEGACY_ACTIVE_CASE_KEY);
        }
      } catch (error) {
        console.error("Error fetching organizations:", error);
      } finally {
        if (!cancelled) setLoading(false);
      }
    }

    void fetchOrganizations();
    return () => {
      cancelled = true;
    };
  }, []);

  const navigateToOrganization = (org: Organization) => {
    const currentOrgId = orgId ?? String(org.id);
    const activeModuleId = resolveActiveModuleId(pathname, currentOrgId);
    const orgModule = activeModuleId ? getModuleById(activeModuleId) : null;
    if (orgModule) {
      router.push(orgModule.href(String(org.id)));
    } else if (
      pathname.endsWith("/settings") ||
      pathname.includes("/settings/")
    ) {
      router.push(`/organization/${org.id}/settings`);
    } else {
      router.push(`/organization/${org.id}/overview`);
    }
  };

  const handleSetActiveOrganization = (org: Organization) => {
    setActiveOrganization(org);
    localStorage.setItem(ACTIVE_ORG_KEY, JSON.stringify(org));
    localStorage.removeItem(LEGACY_ACTIVE_CASE_KEY);
    setContextOrganization(org);
    navigateToOrganization(org);
  };

  const handleCreateOrganization = () => {
    router.push("/organizations/new");
  };

  const displayOrg =
    inOrgMode && orgId
      ? organizations.find((o) => String(o.id) === orgId) ?? activeOrganization
      : activeOrganization;

  const textFadeClass = cn(
    "transition-opacity duration-150",
    !isExpanded && "pointer-events-none opacity-0"
  );

  if (loading) {
    return (
      <SidebarMenu>
        <SidebarMenuItem>
          <SidebarMenuButton size="lg" disabled className="justify-start px-1.5">
            <div className="flex aspect-square size-8 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground">
              <Building2 className="size-4" />
            </div>
            <div
              className={cn(
                "grid min-w-0 flex-1 text-left text-sm leading-tight",
                textFadeClass
              )}
            >
              <span className="truncate font-medium text-muted-foreground">
                Loading…
              </span>
              <span className="truncate text-xs text-muted-foreground/70">
                Workspaces
              </span>
            </div>
          </SidebarMenuButton>
        </SidebarMenuItem>
      </SidebarMenu>
    );
  }

  const ActiveIcon = displayOrg ? getOrgIcon(displayOrg.id) : Building2;
  const systemCount = displayOrg?.systems.length ?? 0;

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton
              size="lg"
              tooltip={
                !isExpanded
                  ? displayOrg?.name || "Switch organization"
                  : undefined
              }
              className={cn(
                "justify-start border px-1.5 transition-[border-color,background-color] duration-200 hover:bg-sidebar-accent data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground",
                isExpanded
                  ? "border-sidebar-border/60 bg-sidebar-accent/30"
                  : "border-transparent bg-transparent"
              )}
            >
              <div className="flex aspect-square size-8 shrink-0 items-center justify-center rounded-md bg-primary/15 text-primary">
                <ActiveIcon className="size-4" />
              </div>
              <div
                className={cn(
                  "grid min-w-0 flex-1 text-left text-sm leading-tight",
                  textFadeClass
                )}
              >
                <span className="truncate font-semibold">
                  {displayOrg?.name || "Select Organization"}
                </span>
                <span className="truncate text-xs text-muted-foreground">
                  {displayOrg
                    ? `${systemCount} ${systemCount === 1 ? "system" : "systems"}`
                    : "No organization selected"}
                </span>
              </div>
              <CaretSortIcon
                className={cn(
                  "ml-auto size-4 shrink-0 text-muted-foreground",
                  textFadeClass
                )}
              />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent
            className="w-[--radix-dropdown-menu-trigger-width] min-w-60 rounded-lg"
            align="start"
            side={isMobile ? "bottom" : "right"}
            sideOffset={6}
          >
            <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
              Organizations
            </DropdownMenuLabel>
            <div className="max-h-64 overflow-y-auto">
              {organizations.map((org) => {
                const Icon = getOrgIcon(org.id);
                const isSelected = displayOrg?.id === org.id;
                const count = org.systems.length;
                return (
                  <DropdownMenuItem
                    key={org.id}
                    onClick={() => handleSetActiveOrganization(org)}
                    className={cn(
                      "gap-2.5 p-2 cursor-pointer",
                      isSelected && "bg-accent"
                    )}
                  >
                    <div className="flex size-6 shrink-0 items-center justify-center rounded-md border bg-background">
                      <Icon className="size-3.5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">
                        {org.name}
                      </div>
                      <div className="text-[11px] text-muted-foreground">
                        {count} {count === 1 ? "system" : "systems"}
                      </div>
                    </div>
                    {isSelected && (
                      <Check className="size-4 shrink-0 text-primary" />
                    )}
                  </DropdownMenuItem>
                );
              })}
            </div>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              className="gap-2 p-2 cursor-pointer"
              onClick={handleCreateOrganization}
            >
              <div className="flex size-6 shrink-0 items-center justify-center rounded-md border bg-background">
                <PlusIcon className="size-3.5" />
              </div>
              <div className="font-medium">New Organization</div>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}

/** @deprecated Use OrganizationSwitcher */
export const TeamSwitcher = OrganizationSwitcher;
