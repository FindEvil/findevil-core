import type { LucideIcon } from "lucide-react";
import {
  LayoutDashboard,
  Search,
  Clock,
  AlertCircle,
  Server,
  Network,
  Users,
  FileBox,
  Briefcase,
} from "lucide-react";

export type OrgModuleGroup = "overview" | "investigate" | "assets" | "admin";

export type OrgModuleBadge = "beta" | "new";

export type OrgModule = {
  id: string;
  label: string;
  icon: LucideIcon;
  group: OrgModuleGroup;
  order: number;
  href: (orgId: string) => string;
  badge?: OrgModuleBadge;
  featureFlag?: string;
};

export type OrgSubRouteMapping = {
  pathPattern: string;
  parentModuleId: string;
};

export const ORG_GROUP_LABELS: Record<OrgModuleGroup, string> = {
  overview: "Overview",
  investigate: "Investigate",
  assets: "Assets",
  admin: "Admin",
};

export const ORG_MODULES: OrgModule[] = [
  {
    id: "overview",
    label: "Overview",
    icon: LayoutDashboard,
    group: "overview",
    order: 10,
    href: (orgId) => `/organization/${orgId}/overview`,
  },
  {
    id: "search",
    label: "Search",
    icon: Search,
    group: "investigate",
    order: 20,
    href: (orgId) => `/organization/${orgId}/search`,
  },
  {
    id: "incident-timeline",
    label: "Incident Timeline",
    icon: Clock,
    group: "investigate",
    order: 30,
    href: (orgId) => `/organization/${orgId}/incident-timeline`,
  },
  {
    id: "detections",
    label: "Detections",
    icon: AlertCircle,
    group: "investigate",
    order: 40,
    href: (orgId) => `/organization/${orgId}/detections`,
  },
  {
    id: "investigation-cases",
    label: "Cases",
    icon: Briefcase,
    group: "investigate",
    order: 45,
    href: (orgId) => `/organization/${orgId}/investigation-cases`,
    featureFlag: "investigation_cases_enabled",
  },
  {
    id: "systems",
    label: "Systems",
    icon: Server,
    group: "assets",
    order: 50,
    href: (orgId) => `/organization/${orgId}/systems`,
  },
  {
    id: "filevault",
    label: "FileVault",
    icon: FileBox,
    group: "assets",
    order: 55,
    href: (orgId) => `/organization/${orgId}/filevault`,
  },
  {
    id: "network",
    label: "Network",
    icon: Network,
    group: "assets",
    order: 60,
    href: (orgId) => `/organization/${orgId}/network`,
  },
  {
    id: "identity",
    label: "Identity",
    icon: Users,
    group: "assets",
    order: 70,
    href: (orgId) => `/organization/${orgId}/identities`,
  },
];

export const ORG_SUB_ROUTE_MAPPINGS: OrgSubRouteMapping[] = [
  { pathPattern: "identities", parentModuleId: "identity" },
  { pathPattern: "identity/*", parentModuleId: "identity" },
  { pathPattern: "system/*", parentModuleId: "systems" },
  { pathPattern: "investigation-cases/*", parentModuleId: "investigation-cases" },
];

export const VALID_TAB_REDIRECTS: Record<string, string> = {
  overview: "overview",
  search: "search",
  /** Legacy tab / bookmark segment */
  "search-triage": "search",
  "incident-timeline": "incident-timeline",
  systems: "systems",
  filevault: "filevault",
  network: "network",
  users: "identities",
  identities: "identities",
  detections: "detections",
  "investigation-cases": "investigation-cases",
};

const ORG_ROUTE_PREFIX = /^\/organization\/([^/]+)/;

export function getOrgIdFromPathname(pathname: string): string | null {
  const match = pathname.match(ORG_ROUTE_PREFIX);
  return match ? match[1] : null;
}

export function isOrgRoute(pathname: string): boolean {
  return ORG_ROUTE_PREFIX.test(pathname);
}

function matchesPathPattern(relative: string, pattern: string): boolean {
  if (pattern.endsWith("/*")) {
    const prefix = pattern.slice(0, -2);
    return relative === prefix || relative.startsWith(`${prefix}/`);
  }
  return relative === pattern;
}

export function resolveActiveModuleId(
  pathname: string,
  orgId: string
): string | null {
  const base = `/organization/${orgId}`;
  if (pathname === base) {
    return "overview";
  }
  if (!pathname.startsWith(`${base}/`)) {
    return null;
  }

  const relative = pathname.slice(base.length + 1);

  if (relative === "settings" || relative.startsWith("settings/")) {
    return null;
  }

  const sortedModules = [...ORG_MODULES].sort(
    (a, b) => b.id.length - a.id.length
  );
  for (const mod of sortedModules) {
    if (relative === mod.id || relative.startsWith(`${mod.id}/`)) {
      return mod.id;
    }
  }

  for (const mapping of ORG_SUB_ROUTE_MAPPINGS) {
    if (matchesPathPattern(relative, mapping.pathPattern)) {
      return mapping.parentModuleId;
    }
  }

  return null;
}

export function getModuleById(moduleId: string): OrgModule | undefined {
  return ORG_MODULES.find((m) => m.id === moduleId);
}
