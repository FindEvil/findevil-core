"use client";

import type { ReactNode } from "react";
import type { AssistantModule } from "./lib/investigation-assistant-api";
import type { SelectionContext } from "./lib/investigation-assistant-selection";

/** Core edition — Investigation AI chrome is Forensics-only. */

export function InvestigationAiProviders({
  children,
}: {
  orgId: string;
  orgName: string;
  children: ReactNode;
}) {
  return <>{children}</>;
}

export function InvestigationAiToolbarButtons(props: {
  assistantSelection: SelectionContext & { module?: AssistantModule };
  activeModule: AssistantModule;
}) {
  void props;
  return null;
}

export function InvestigationAiOverlays() {
  return null;
}

export function InvestigationAiBanners() {
  return null;
}