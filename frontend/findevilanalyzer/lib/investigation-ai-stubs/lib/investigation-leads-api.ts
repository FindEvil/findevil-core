import type { AssistantStatus } from "./investigation-assistant-api";

export type InvestigationLead = Record<string, unknown>;

export function isLeadsUiEnabled(status: AssistantStatus | null | undefined): boolean {
  void status;
  return false;
}

export function searchPivotHref(orgId: string, q: string): string {
  void orgId;
  void q;
  return "#";
}