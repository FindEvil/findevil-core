"use client";

import React, { createContext, useContext, useMemo } from "react";
import type { AssistantStatus, ConversationContext } from "../lib/investigation-assistant-api";
import type { SelectionContext } from "../lib/investigation-assistant-selection";

export type ContextAttachment = { kind: string; label: string; ref?: string };
export type { SelectionContext };

const disabledStatus: AssistantStatus = {
  enabled: false,
  global_enabled: false,
  organization_enabled: false,
  leads_enabled: false,
  triage_jobs_enabled: false,
  investigation_cases_enabled: false,
  malware_analysis_enabled: false,
  read_only: true,
};

const Ctx = createContext<{
  orgId: string;
  orgName: string;
  open: boolean;
  setOpen: (open: boolean) => void;
  openAssistant: (selection?: SelectionContext) => void;
  selection: SelectionContext;
  setSelection: (s: SelectionContext) => void;
  clearSelection: () => void;
  removeAttachment: () => void;
  status: AssistantStatus | null;
  statusLoading: boolean;
  statusError: string | null;
  refreshStatus: () => Promise<void>;
  toApiContext: () => ConversationContext;
  incidentTimelineSelectedHosts: string[];
  setIncidentTimelineSelectedHosts: (hostNames: string[]) => void;
} | null>(null);

export function InvestigationAssistantProvider({
  orgId,
  orgName,
  children,
}: {
  orgId: string;
  orgName: string;
  children: React.ReactNode;
}) {
  const value = useMemo(
    () => ({
      orgId,
      orgName,
      open: false,
      setOpen: () => {},
      openAssistant: (selection?: SelectionContext) => {
        void selection;
      },
      selection: {},
      setSelection: () => {},
      clearSelection: () => {},
      removeAttachment: () => {},
      status: disabledStatus,
      statusLoading: false,
      statusError: null,
      refreshStatus: async () => {},
      toApiContext: () => ({}),
      incidentTimelineSelectedHosts: [] as string[],
      setIncidentTimelineSelectedHosts: () => {},
    }),
    [orgId, orgName],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useInvestigationAssistantOptional() {
  return useContext(Ctx);
}

export function useInvestigationAssistant() {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("InvestigationAssistantProvider missing");
  return ctx;
}