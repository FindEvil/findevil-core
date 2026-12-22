"use client";

import {
  OsintProviderCard,
  OsintProviderDialog,
  type OsintIntegrationStatus,
} from "@/components/OsintProviderIntegration";
import { VirusTotalLogo } from "@/components/SecurityToolLogos";

export type VirusTotalIntegrationStatus = OsintIntegrationStatus;

const VT_FIELDS = [
  {
    key: "api_base_url",
    label: "API base URL",
    type: "url" as const,
    placeholder: "https://www.virustotal.com/api/v3",
  },
  {
    key: "api_key",
    label: "API key",
    type: "password" as const,
    placeholder: "VirusTotal API key",
    required: true,
  },
];

export function VirusTotalOsintCard({
  organizationId,
  onIntegrationChange,
}: {
  organizationId: string;
  onIntegrationChange?: () => void | Promise<void>;
}) {
  return (
    <OsintProviderCard
      organizationId={organizationId}
      providerId="virustotal"
      name="VirusTotal"
      description="OSINT hash reputation for ScriptBlock / FileVault recognition"
      icon={VirusTotalLogo}
      fields={VT_FIELDS}
      useLegacyVirusTotalEndpoints
      onIntegrationChange={onIntegrationChange}
    />
  );
}

export function VirusTotalOsintDialog({
  organizationId,
  open,
  onOpenChange,
  onIntegrationChange,
}: {
  organizationId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onIntegrationChange?: () => void | Promise<void>;
}) {
  const routes = {
    status: `/api/organizations/${organizationId}/integrations/virustotal/`,
    test: `/api/organizations/${organizationId}/integrations/virustotal/test/`,
    save: `/api/organizations/${organizationId}/integrations/virustotal/`,
  };
  return (
    <OsintProviderDialog
      providerId="virustotal"
      name="VirusTotal"
      description="Store an org VirusTotal API key for hash lookups during triage. FindEvil never uploads evidence bytes — hash lookup only."
      fields={VT_FIELDS}
      routes={routes}
      open={open}
      onOpenChange={onOpenChange}
      onIntegrationChange={onIntegrationChange}
    />
  );
}
