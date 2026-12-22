"use client";

import { useState } from "react";
import { useParams, usePathname, useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Settings, Download } from "lucide-react";
import { IncompleteSetupBanner } from "@/components/org-setup/IncompleteSetupBanner";
import { AcquireWizard } from "@/components/acquire/AcquireWizard";
import { useOrganizationDetail } from "@/hooks/use-organization-detail";
import { OrganizationDetailProvider } from "@/contexts/OrganizationDetailContext";
import {
  InvestigationAiBanners,
  InvestigationAiOverlays,
  InvestigationAiProviders,
  InvestigationAiToolbarButtons,
} from "@/forensics-ai/shell";
import { resolveActiveModuleId } from "@/config/org-modules";
import type { AssistantModule } from "@/forensics-ai/lib/investigation-assistant-api";
import { deriveSelectionFromPathname } from "@/forensics-ai/lib/investigation-assistant-selection";

function toAssistantModule(moduleId: string | null): AssistantModule {
  switch (moduleId) {
    case "overview":
    case "search":
    case "search-triage":
    case "incident-timeline":
    case "detections":
    case "identities":
    case "systems":
    case "investigation-cases":
      return moduleId === "search-triage" ? "search" : moduleId;
    default:
      return "other";
  }
}

export default function OrganizationLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const params = useParams();
  const router = useRouter();
  const pathname = usePathname() || "";
  const orgId = params?.id as string | undefined;
  const { organization, loading, loadError, refetch } =
    useOrganizationDetail(orgId);
  const [isAcquireWizardOpen, setIsAcquireWizardOpen] = useState(false);
  const resolvedModuleId = orgId
    ? resolveActiveModuleId(pathname, orgId)
    : null;
  const isNetworkPage = resolvedModuleId === "network";
  const activeModule = toAssistantModule(resolvedModuleId);
  const assistantSelection = orgId
    ? deriveSelectionFromPathname(pathname, orgId, activeModule)
    : { module: activeModule as AssistantModule };

  if (!orgId) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center p-6">
        <p className="text-muted-foreground">Invalid organization.</p>
      </div>
    );
  }

  if (loading) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center p-6">
        <div className="text-center space-y-2">
          <h1 className="text-2xl font-semibold">Loading organization...</h1>
          <p className="text-muted-foreground">Please wait.</p>
        </div>
      </div>
    );
  }

  if (loadError || !organization) {
    const message =
      loadError === "not_found"
        ? "Organization not found."
        : loadError === "forbidden"
          ? "You do not have access to this organization."
          : "Could not load organization.";

    return (
      <div className="flex min-h-[50vh] items-center justify-center p-6">
        <div className="text-center space-y-4">
          <h1 className="text-2xl font-semibold">{message}</h1>
          <div className="flex justify-center gap-2">
            <Button variant="outline" onClick={() => router.push("/")}>
              Back to dashboard
            </Button>
            <Button onClick={() => void refetch()}>Try again</Button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <OrganizationDetailProvider
      orgId={orgId}
      organization={organization}
      loading={loading}
      loadError={loadError}
      refetch={refetch}
    >
      <InvestigationAiProviders orgId={orgId} orgName={organization.name}>
        <div className={isNetworkPage ? "w-full max-w-none space-y-2.5 py-2.5" : "w-full max-w-none space-y-6 py-6"}>
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-baseline gap-3 min-w-0">
              <h1 className={isNetworkPage ? "text-xl font-bold tracking-tight truncate min-w-0" : "text-3xl font-bold tracking-tight truncate min-w-0"}>
                {organization.name}
              </h1>
              {isNetworkPage && (
                <span className="hidden sm:inline text-xs text-muted-foreground truncate">
                  Environment &amp; Network Map
                </span>
              )}
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <InvestigationAiToolbarButtons
                assistantSelection={assistantSelection}
                activeModule={activeModule}
              />
              <Button
                variant="default"
                size="sm"
                className="flex items-center gap-2"
                onClick={() => setIsAcquireWizardOpen(true)}
              >
                <Download className="h-4 w-4" />
                Acquire
              </Button>
              <Button
                variant="outline"
                size="icon"
                aria-label="Organization settings"
                onClick={() => router.push(`/organization/${orgId}/settings`)}
              >
                <Settings className="h-4 w-4" />
              </Button>
            </div>
          </div>

          {!isNetworkPage && (
            <>
              <IncompleteSetupBanner
                organizationId={organization.id}
                falconConfigured={organization.falcon_configured}
                storageConfigured={organization.storage_configured}
              />
              <InvestigationAiBanners />
            </>
          )}

          {children}
        </div>

        <InvestigationAiOverlays />

        <AcquireWizard
          open={isAcquireWizardOpen}
          onOpenChange={setIsAcquireWizardOpen}
          organizationId={organization.id}
          onComplete={refetch}
        />
      </InvestigationAiProviders>
    </OrganizationDetailProvider>
  );
}