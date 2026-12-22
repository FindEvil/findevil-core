"use client";

import React, { createContext, useContext } from "react";
import type { OrganizationDetail } from "@/types/OrganizationDetail";
import type { OrganizationLoadError } from "@/hooks/use-organization-detail";

interface OrganizationDetailContextValue {
  organization: OrganizationDetail | null;
  loading: boolean;
  loadError: OrganizationLoadError;
  refetch: () => Promise<void>;
  orgId: string;
}

const OrganizationDetailContext =
  createContext<OrganizationDetailContextValue | null>(null);

export function OrganizationDetailProvider({
  orgId,
  organization,
  loading,
  loadError,
  refetch,
  children,
}: {
  orgId: string;
  organization: OrganizationDetail | null;
  loading: boolean;
  loadError: OrganizationLoadError;
  refetch: () => Promise<void>;
  children: React.ReactNode;
}) {
  return (
    <OrganizationDetailContext.Provider
      value={{ organization, loading, loadError, refetch, orgId }}
    >
      {children}
    </OrganizationDetailContext.Provider>
  );
}

export function useOrganizationDetailContext() {
  const context = useContext(OrganizationDetailContext);
  if (!context) {
    throw new Error(
      "useOrganizationDetailContext must be used within OrganizationDetailProvider"
    );
  }
  return context;
}
