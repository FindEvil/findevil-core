"use client";

import SearchResults from "@/components/SearchResults";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";

export function SearchModule() {
  const { organization, orgId } = useOrganizationDetailContext();

  if (!organization) return null;

  return (
    <div className="flex flex-col gap-3">
      <SearchResults
        systemName={null}
        caseName={organization.organization_name_for_es ?? organization.name}
        caseId={Number(orgId)}
      />
    </div>
  );
}

/** @deprecated Use SearchModule */
export const SearchTriageModule = SearchModule;
