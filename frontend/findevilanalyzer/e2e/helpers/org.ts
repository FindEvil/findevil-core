import type { Page } from "@playwright/test";
import { apiJson } from "./auth";

export type OrgSummary = {
  id: number;
  name: string;
  systems?: { id: number; name: string; status?: string }[];
};

export async function listOrganizations(page: Page): Promise<OrgSummary[]> {
  const res = await apiJson<OrgSummary[]>(page, "/api/organizations/");
  return res.data || [];
}

export async function requireOrgByName(
  page: Page,
  name: string
): Promise<OrgSummary> {
  const orgs = await listOrganizations(page);
  const org = orgs.find((o) => o.name === name);
  if (!org) {
    throw new Error(
      `Organization "${name}" not found. Run: python manage.py seed_smoke_data …`
    );
  }
  return org;
}

export async function firstCaseId(
  page: Page,
  orgId: number
): Promise<string | null> {
  const res = await apiJson<{ results?: { id: string }[] } | { id: string }[]>(
    page,
    `/api/organizations/${orgId}/investigation-cases/`
  );
  const list = Array.isArray(res.data)
    ? res.data
    : res.data?.results || [];
  return list[0]?.id != null ? String(list[0].id) : null;
}
