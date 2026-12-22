"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  ArrowLeft,
  Building2,
  Shield,
  ChevronsUpDown,
  FileCode,
  Home,
  Laptop,
  LayoutDashboard,
  LogOut,
  MessageCircle,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  ShieldAlert,
  Sun,
  User,
  Zap,
} from "lucide-react";

import { FindEvilWordmark } from "@/components/FindEvilLogo";
import { OrgSidebarNav } from "@/components/org-sidebar-nav";
import { OrganizationSwitcher } from "@/components/team-switcher";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarSeparator,
  useSidebar,
} from "@/components/ui/sidebar";
import { Switch } from "@/components/ui/switch";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { useTheme } from "./ThemeContext";
import { themes } from "../config/themes";
import type { ThemePalette } from "../config/themes";
import { clearAuth } from "@/lib/auth";
import { fetchCurrentUserShared } from "@/lib/shared-api-cache";
import {
  getOrgIdFromPathname,
  isOrgRoute,
  resolveActiveModuleId,
} from "@/config/org-modules";

const themeIcons = {
  light: { icon: Sun, color: "text-yellow-500" },
  dark: { icon: Moon, color: "text-blue-500" },
  system: { icon: Laptop, color: "text-gray-500" },
  classic: { icon: Monitor, color: "text-slate-500" },
  synthwave: { icon: Zap, color: "text-purple-500" },
  standard: { icon: LayoutDashboard, color: "text-slate-600" },
  "t3-chat": { icon: MessageCircle, color: "text-rose-500" },
} as const;

type ThemeIconName = keyof typeof themeIcons;

type MeResponse = {
  id: number;
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  avatar_url: string | null;
  is_staff?: boolean;
};

function displayNameFromMe(u: MeResponse): string {
  const full = `${u.first_name} ${u.last_name}`.trim();
  return full || u.username;
}

function initialsFromName(name: string, username: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }
  if (parts.length === 1 && parts[0].length >= 2) {
    return parts[0].slice(0, 2).toUpperCase();
  }
  return (username.slice(0, 2) || "?").toUpperCase();
}

const primaryGlobalNav = [
  {
    title: "Home",
    url: "/",
    icon: Home,
    match: (path: string) => path === "/",
  },
  {
    title: "Organizations",
    url: "/organizations",
    icon: Building2,
    match: (path: string) =>
      path === "/organizations" || path.startsWith("/organizations/"),
  },
];

const platformLinks = [
  {
    title: "Rule Library",
    url: "/detections",
    icon: ShieldAlert,
    match: (path: string) =>
      path === "/detections" || path.startsWith("/detections/"),
  },
  {
    title: "Parsers",
    url: "/file-scanners",
    icon: FileCode,
    match: (path: string) =>
      path === "/file-scanners" || path.startsWith("/file-scanners/"),
  },
];

const accountGlobalLinks = [
  ...platformLinks,
  {
    title: "Settings",
    url: "/settings",
    icon: Settings,
    match: (path: string) =>
      path === "/settings" || path.startsWith("/settings/"),
  },
];

export function AppSidebar() {
  const router = useRouter();
  const pathname = usePathname() ?? "";
  const { theme, setTheme, setMode, resolvedDark } = useTheme();
  const { state, isMobile, setOpen, setOpenMobile, toggleSidebar } =
    useSidebar();
  const isExpanded = state === "expanded";
  const orgId = getOrgIdFromPathname(pathname);
  const inOrgMode = isOrgRoute(pathname) && orgId != null;
  const activeModuleId =
    inOrgMode && orgId ? resolveActiveModuleId(pathname, orgId) : null;

  const [me, setMe] = React.useState<{
    name: string;
    email: string;
    username: string;
    avatarUrl: string | null;
    isStaff: boolean;
  } | null>(null);

  const mountedRef = React.useRef(true);
  React.useLayoutEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadMe = React.useCallback(async (signal?: AbortSignal, force = false) => {
    const data = await fetchCurrentUserShared<MeResponse>({ force });
    if (!data || signal?.aborted) return;
    if (!mountedRef.current) return;
    setMe({
      name: displayNameFromMe(data),
      email: data.email || "",
      username: data.username,
      avatarUrl: data.avatar_url,
      isStaff: Boolean(data.is_staff),
    });
  }, []);

  React.useEffect(() => {
    const ac = new AbortController();
    void loadMe(ac.signal);
    return () => ac.abort();
  }, [loadMe]);

  React.useEffect(() => {
    const onProfileUpdated = () => {
      void loadMe(undefined, true);
    };
    window.addEventListener("profile-updated", onProfileUpdated);
    return () => window.removeEventListener("profile-updated", onProfileUpdated);
  }, [loadMe]);

  // Close mobile drawer on route change; keep desktop sidebar state persistent.
  React.useEffect(() => {
    if (isMobile) {
      setOpenMobile(false);
    }
  }, [pathname, isMobile, setOpenMobile]);

  const handleLogout = () => {
    clearAuth();
    router.push("/login");
    router.refresh();
  };

  const labelFadeClass = cn(
    "whitespace-nowrap transition-opacity duration-150",
    !isExpanded && "pointer-events-none opacity-0"
  );

  return (
    <Sidebar
      side="left"
      collapsible="icon"
      variant="sidebar"
      className="border-r border-border"
    >
      <div
        role="presentation"
        className={cn(
          "flex h-full w-full flex-col",
          !isExpanded && "cursor-pointer"
        )}
        onClick={(e) => {
          if (state !== "collapsed") return;
          const target = e.target;
          const isInteractive =
            target instanceof Element &&
            target.closest("a, button, [role='button'], [role='menuitem']");
          if (!isInteractive) {
            setOpen(true);
          }
        }}
      >
        <SidebarHeader className="gap-2 border-b border-sidebar-border/60 p-2.5 pb-2">
          <div
            className={cn(
              "overflow-hidden transition-[max-height,opacity,margin] duration-200 ease-in-out",
              isExpanded
                ? "max-h-16 opacity-100"
                : "pointer-events-none -mb-2 max-h-0 opacity-0"
            )}
          >
            <Link
              href="/"
              tabIndex={isExpanded ? undefined : -1}
              aria-hidden={!isExpanded}
              aria-label="Find Evil Home"
              className="block w-full rounded-md px-1 py-1 text-sidebar-foreground transition-opacity hover:opacity-85"
            >
              <FindEvilWordmark className="h-auto w-full text-sidebar-foreground" />
            </Link>
          </div>

          <OrganizationSwitcher
            isExpanded={isExpanded}
            orgId={orgId}
            inOrgMode={inOrgMode}
          />

          {inOrgMode && (
            <div
              className={cn(
                "flex items-center transition-[gap] duration-200 ease-in-out",
                isExpanded ? "gap-1" : "gap-0"
              )}
            >
              <SidebarMenu className="min-w-0 flex-1">
                <SidebarMenuItem>
                  <SidebarMenuButton
                    asChild
                    size="sm"
                    tooltip={!isExpanded ? "All Organizations" : undefined}
                    className="h-7 gap-2 px-3.5 text-xs text-sidebar-foreground/75 hover:text-sidebar-foreground"
                  >
                    <Link href="/">
                      <ArrowLeft className="size-3.5 shrink-0" />
                      <span className={labelFadeClass}>All Organizations</span>
                    </Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              </SidebarMenu>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                tabIndex={isExpanded ? undefined : -1}
                aria-hidden={!isExpanded}
                onClick={toggleSidebar}
                aria-label="Collapse sidebar"
                title="Collapse sidebar (⌘B)"
                className={cn(
                  "hidden h-7 shrink-0 overflow-hidden text-sidebar-foreground/70 transition-[width,opacity] duration-150 ease-in-out hover:bg-sidebar-accent hover:text-sidebar-accent-foreground md:inline-flex",
                  isExpanded
                    ? "w-7 opacity-100"
                    : "pointer-events-none w-0 opacity-0"
                )}
              >
                <PanelLeftClose className="size-4" />
              </Button>
            </div>
          )}

          <div
            className={cn(
              "hidden overflow-hidden transition-[max-height,opacity,margin] duration-200 ease-in-out md:block",
              !isExpanded
                ? "max-h-8 opacity-100"
                : "pointer-events-none -mt-2 max-h-0 opacity-0"
            )}
          >
            <SidebarMenu>
              <SidebarMenuItem>
                <SidebarMenuButton
                  type="button"
                  size="sm"
                  tabIndex={!isExpanded ? undefined : -1}
                  aria-hidden={isExpanded}
                  onClick={toggleSidebar}
                  tooltip="Expand sidebar (⌘B)"
                  aria-label="Expand sidebar"
                  className="h-7 gap-2 px-3.5 text-xs text-sidebar-foreground/75 hover:text-sidebar-foreground"
                >
                  <PanelLeftOpen className="size-3.5 shrink-0" />
                  <span className="sr-only">Expand sidebar</span>
                </SidebarMenuButton>
              </SidebarMenuItem>
            </SidebarMenu>
          </div>
        </SidebarHeader>

        <SidebarContent className="gap-0.5 py-1">
          {inOrgMode && orgId ? (
            <>
              <OrgSidebarNav
                orgId={orgId}
                activeModuleId={activeModuleId}
                isExpanded={isExpanded}
              />
              <SidebarSeparator className="my-1" />
              <SidebarGroup className="px-2 py-1.5">
                <SidebarGroupLabel className="h-6 text-[11px] uppercase tracking-wider text-sidebar-foreground/60">
                  Platform
                </SidebarGroupLabel>
                <SidebarMenu className="gap-0.5">
                  {platformLinks.map((item) => {
                    const isActive = item.match(pathname);
                    return (
                      <SidebarMenuItem key={item.title}>
                        <SidebarMenuButton
                          asChild
                          isActive={isActive}
                          tooltip={!isExpanded ? item.title : undefined}
                          className={cn(
                            "h-8 gap-2.5",
                            isActive && "font-medium"
                          )}
                        >
                          <Link href={item.url}>
                            <item.icon className="size-[1.05rem] shrink-0" />
                            <span className={labelFadeClass}>{item.title}</span>
                          </Link>
                        </SidebarMenuButton>
                      </SidebarMenuItem>
                    );
                  })}
                </SidebarMenu>
              </SidebarGroup>
            </>
          ) : (
            <>
              <SidebarGroup className="px-2 py-1.5">
                <SidebarMenu className="gap-0.5">
                  {primaryGlobalNav.map((item, idx) => {
                    const isActive = item.match(pathname);
                    return (
                      <SidebarMenuItem
                        key={item.title}
                        className={cn(
                          idx === 0 &&
                            "flex items-center transition-[gap] duration-200 ease-in-out",
                          idx === 0 && (isExpanded ? "gap-1" : "gap-0")
                        )}
                      >
                        <SidebarMenuButton
                          asChild
                          isActive={isActive}
                          tooltip={!isExpanded ? item.title : undefined}
                          className={cn(
                            "h-8 gap-2.5",
                            idx === 0 && "min-w-0 flex-1",
                            isActive && "font-medium"
                          )}
                        >
                          <Link href={item.url}>
                            <item.icon className="size-[1.05rem] shrink-0" />
                            <span className={labelFadeClass}>{item.title}</span>
                          </Link>
                        </SidebarMenuButton>
                        {idx === 0 && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            tabIndex={isExpanded ? undefined : -1}
                            aria-hidden={!isExpanded}
                            onClick={toggleSidebar}
                            aria-label="Collapse sidebar"
                            title="Collapse sidebar (⌘B)"
                            className={cn(
                              "hidden h-7 shrink-0 overflow-hidden text-sidebar-foreground/70 transition-[width,opacity] duration-150 ease-in-out hover:bg-sidebar-accent hover:text-sidebar-accent-foreground md:inline-flex",
                              isExpanded
                                ? "w-7 opacity-100"
                                : "pointer-events-none w-0 opacity-0"
                            )}
                          >
                            <PanelLeftClose className="size-4" />
                          </Button>
                        )}
                      </SidebarMenuItem>
                    );
                  })}
                </SidebarMenu>
              </SidebarGroup>

              <SidebarGroup className="px-2 py-1.5">
                <SidebarGroupLabel className="h-6 text-[11px] uppercase tracking-wider text-sidebar-foreground/60">
                  Platform
                </SidebarGroupLabel>
                <SidebarMenu className="gap-0.5">
                  {accountGlobalLinks.map((item) => {
                    const isActive = item.match(pathname);
                    return (
                      <SidebarMenuItem key={item.title}>
                        <SidebarMenuButton
                          asChild
                          isActive={isActive}
                          tooltip={!isExpanded ? item.title : undefined}
                          className={cn(
                            "h-8 gap-2.5",
                            isActive && "font-medium"
                          )}
                        >
                          <Link href={item.url}>
                            <item.icon className="size-[1.05rem] shrink-0" />
                            <span className={labelFadeClass}>{item.title}</span>
                          </Link>
                        </SidebarMenuButton>
                      </SidebarMenuItem>
                    );
                  })}
                  {me?.isStaff ? (
                    <SidebarMenuItem>
                      <SidebarMenuButton
                        asChild
                        isActive={
                          pathname === "/enterprise/admin/user-access" ||
                          pathname.startsWith("/enterprise/admin/user-access/")
                        }
                        tooltip={!isExpanded ? "User access" : undefined}
                        className={cn(
                          "h-8 gap-2.5",
                          (pathname === "/enterprise/admin/user-access" ||
                            pathname.startsWith(
                              "/enterprise/admin/user-access/"
                            )) &&
                            "font-medium"
                        )}
                      >
                        <Link href="/enterprise/admin/user-access">
                          <Shield className="size-[1.05rem] shrink-0" />
                          <span className={labelFadeClass}>User access</span>
                        </Link>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  ) : null}
                </SidebarMenu>
              </SidebarGroup>
            </>
          )}
        </SidebarContent>

        <SidebarFooter className="border-t border-border p-2">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                title={isExpanded ? undefined : "Account & Theme"}
                aria-label="Profile menu"
                className="h-auto w-full justify-start gap-2.5 overflow-hidden px-2 py-1.5 text-sidebar-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground"
              >
                <Avatar className="h-8 w-8 shrink-0 rounded-md">
                  {me?.avatarUrl ? (
                    <AvatarImage
                      src={me.avatarUrl}
                      alt=""
                      className="object-cover"
                    />
                  ) : null}
                  <AvatarFallback className="rounded-md text-xs font-medium">
                    {me ? initialsFromName(me.name, me.username) : "…"}
                  </AvatarFallback>
                </Avatar>
                <div
                  className={cn(
                    "grid min-w-0 flex-1 text-left text-sm leading-tight transition-opacity duration-150",
                    !isExpanded && "pointer-events-none opacity-0"
                  )}
                >
                  <span className="truncate font-semibold">
                    {me?.name ?? "…"}
                  </span>
                  <span className="truncate text-xs text-muted-foreground">
                    {me?.email ?? ""}
                  </span>
                </div>
                <ChevronsUpDown
                  className={cn(
                    "size-4 shrink-0 text-muted-foreground transition-opacity duration-150",
                    !isExpanded && "pointer-events-none opacity-0"
                  )}
                />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent
              align="end"
              side={isMobile ? "top" : "right"}
              sideOffset={6}
              className="w-60"
            >
              <DropdownMenuLabel className="font-normal">
                <div className="flex flex-col space-y-0.5">
                  <p className="truncate text-sm font-medium">
                    {me?.name ?? "Account"}
                  </p>
                  {me?.email && (
                    <p className="truncate text-xs text-muted-foreground">
                      {me.email}
                    </p>
                  )}
                </div>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem asChild>
                <Link
                  href="/settings"
                  className="flex cursor-pointer items-center gap-2"
                >
                  <User className="h-4 w-4" />
                  <span>Profile</span>
                </Link>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
                Theme
              </DropdownMenuLabel>
              {themes.map((t) => {
                const ThemeIcon =
                  themeIcons[t.name as ThemeIconName]?.icon || Monitor;
                return (
                  <DropdownMenuItem
                    key={t.name}
                    onSelect={() => setTheme(t.name as ThemePalette)}
                    className={cn(
                      "cursor-pointer",
                      theme === t.name && "bg-accent font-medium"
                    )}
                  >
                    <ThemeIcon
                      className={cn(
                        "mr-2 h-4 w-4",
                        themeIcons[t.name as ThemeIconName]?.color ||
                          "text-muted-foreground"
                      )}
                    />
                    {t.label}
                  </DropdownMenuItem>
                );
              })}
              <DropdownMenuLabel className="flex items-center justify-between gap-4 font-normal">
                <span className="text-sm">Appearance</span>
                <div className="flex items-center gap-1.5">
                  <Sun
                    className={cn(
                      "h-3.5 w-3.5 shrink-0 transition-opacity",
                      !resolvedDark
                        ? "text-yellow-500 opacity-100"
                        : "text-muted-foreground opacity-50"
                    )}
                  />
                  <Switch
                    checked={resolvedDark}
                    onCheckedChange={() =>
                      setMode(resolvedDark ? "light" : "dark")
                    }
                    aria-label="Toggle light or dark mode"
                  />
                  <Moon
                    className={cn(
                      "h-3.5 w-3.5 shrink-0 transition-opacity",
                      resolvedDark
                        ? "text-blue-500 opacity-100"
                        : "text-muted-foreground opacity-50"
                    )}
                  />
                </div>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                className="cursor-pointer text-destructive focus:text-destructive"
                onSelect={() => handleLogout()}
              >
                <LogOut className="mr-2 h-4 w-4" />
                <span>Log out</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </SidebarFooter>
      </div>
    </Sidebar>
  );
}
