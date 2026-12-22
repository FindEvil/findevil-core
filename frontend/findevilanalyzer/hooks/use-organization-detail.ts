"use client";

import { useCallback, useEffect, useState } from "react";
import { fetchOrganizationDetailShared } from "@/lib/shared-api-cache";
import type { OrganizationDetail } from "@/types/OrganizationDetail";

export type OrganizationLoadError = "not_found" | "forbidden" | "error" | null;

/** Detail responses are one organization. A list payload (or a missing systems field) must not reach the overview. */
function normalizeOrganizationDetail(
  data: unknown,
  orgId: string
): OrganizationDetail | null {
  let row: unknown = data;
  if (Array.isArray(data)) {
    row =
      data.find(
        (item) =>
          item &&
          typeof item === "object" &&
          String((item as { id?: unknown }).id) === String(orgId)
      ) ?? null;
  }
  if (!row || typeof row !== "object" || Array.isArray(row)) return null;
  const org = row as OrganizationDetail;
  return {
    ...org,
    systems: Array.isArray(org.systems) ? org.systems : [],
  };
}

export function useOrganizationDetail(orgId: string | undefined) {
  const [organization, setOrganization] = useState<OrganizationDetail | null>(
    null
  );
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<OrganizationLoadError>(null);

  const fetchOrganization = useCallback(
    async (force = false) => {
      if (!orgId) {
        setLoadError("error");
        setLoading(false);
        return;
      }

      setLoadError(null);
      try {
        const response = await fetchOrganizationDetailShared(orgId, { force });
        if (response.status === 404) {
          setOrganization(null);
          setLoadError("not_found");
          return;
        }
        if (response.status === 403) {
          setOrganization(null);
          setLoadError("forbidden");
          return;
        }
        if (!response.ok) {
          throw new Error("Failed to fetch organization");
        }

        const data = normalizeOrganizationDetail(response.data, orgId);
        if (!data) {
          throw new Error("Organization response was not an organization");
        }
        setOrganization(data);
        localStorage.setItem(
          "findevil-active-organization",
          JSON.stringify(data)
        );
      } catch (error) {
        console.error("Error fetching organization:", error);
        setOrganization(null);
        setLoadError("error");
      } finally {
        setLoading(false);
      }
    },
    [orgId]
  );

  const refetch = useCallback(async () => {
    await fetchOrganization(true);
  }, [fetchOrganization]);

  useEffect(() => {
    setLoading(true);
    void fetchOrganization(false);
  }, [fetchOrganization]);

  return {
    organization,
    loading,
    loadError,
    refetch,
    setOrganization,
  };
}
