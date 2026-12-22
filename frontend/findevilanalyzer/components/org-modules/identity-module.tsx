"use client";

import { IdentityInventoryPanel } from "@/components/IdentityInventoryPanel";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";

export function IdentityModule() {
  const { organization, orgId } = useOrganizationDetailContext();

  if (!organization) return null;

  return (
    <div className="space-y-5 py-2">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">
          Identities
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Evidence-derived user and machine accounts across this organization.
        </p>
      </div>
      <IdentityInventoryPanel
        organizationId={parseInt(orgId, 10)}
        systems={organization.systems}
      />
    </div>
  );
}

/** @deprecated Use IdentityModule */
export const UsersModule = IdentityModule;
