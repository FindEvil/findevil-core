import type { LucideIcon } from "lucide-react";
import {
  Archive,
  Box,
  Boxes,
  Briefcase,
  Building,
  Building2,
  FileBox,
  Folder,
  Package,
  Shield,
} from "lucide-react";

export const ORG_ICONS: readonly LucideIcon[] = [
  Building2,
  Briefcase,
  Folder,
  Box,
  Archive,
  Package,
  Shield,
  FileBox,
  Boxes,
  Building,
];

/**
 * Deterministic icon index for an organization so icons remain consistent
 * between the Home list and the Sidebar switcher.
 */
export function getOrgIconIndex(orgId: number): number {
  if (!Number.isFinite(orgId)) return 0;
  return Math.abs(Math.trunc(orgId)) % ORG_ICONS.length;
}

export function getOrgIcon(orgId: number): LucideIcon {
  return ORG_ICONS[getOrgIconIndex(orgId)] ?? Building2;
}
