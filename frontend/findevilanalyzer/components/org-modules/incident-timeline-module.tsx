"use client";

import { useEffect, useMemo, useState } from "react";
import { IncidentTimelineView } from "@/components/IncidentTimelineView";
import { AskAssistantButton } from "@/forensics-ai/components/investigation-assistant/AskAssistantButton";
import { useInvestigationAssistantOptional } from "@/forensics-ai/contexts/InvestigationAssistantContext";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";
import { selectionForIncidentTimeline } from "@/forensics-ai/lib/investigation-assistant-selection";

export function IncidentTimelineModule() {
  const { organization, orgId } = useOrganizationDetailContext();
  const assistant = useInvestigationAssistantOptional();
  const [selectedHosts, setSelectedHosts] = useState<string[]>([]);

  const setTimelineHosts = assistant?.setIncidentTimelineSelectedHosts;

  useEffect(() => {
    setTimelineHosts?.(selectedHosts);
  }, [setTimelineHosts, selectedHosts]);

  useEffect(() => {
    return () => setTimelineHosts?.([]);
  }, [setTimelineHosts]);

  const assistantSelection = useMemo(
    () =>
      selectionForIncidentTimeline({
        selectedHostNames: selectedHosts,
        systems: (organization?.systems || []).map((s) => ({
          id: s.id,
          name: s.name,
          hostname: s.hostname,
          folder_path: s.folder_path,
        })),
      }),
    [selectedHosts, organization?.systems]
  );

  if (!organization) return null;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex justify-end">
        <AskAssistantButton selection={assistantSelection} />
      </div>
      <IncidentTimelineView
        caseId={orgId}
        caseName={organization.organization_name_for_es ?? organization.name}
        systems={organization.systems}
        onSelectedHostsChange={setSelectedHosts}
      />
    </div>
  );
}
