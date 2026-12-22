"use client";

import { NetworkDiagram } from "@/components/NetworkDiagram";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";

export function NetworkModule() {
  const { orgId } = useOrganizationDetailContext();

  return (
    <div className="w-full">
      <NetworkDiagram caseId={parseInt(orgId, 10)} />
    </div>
  );
}
