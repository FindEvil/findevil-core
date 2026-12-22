import type { AssistantStatus } from "./investigation-assistant-api";

export function isTriageUiEnabled(status: AssistantStatus | null | undefined): boolean {
  void status;
  return false;
}