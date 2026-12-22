"use client";

import {
  OsintProviderCard,
  OsintProviderDialog,
  type OsintIntegrationStatus,
} from "@/components/OsintProviderIntegration";
import { GreyNoiseLogo } from "@/components/SecurityToolLogos";

const GN_FIELDS = [
  {
    key: "api_key",
    label: "API key",
    type: "password" as const,
    placeholder: "GreyNoise API key (key header)",
    required: true,
  },
];

export function GreyNoiseOsintCard({
  organizationId,
  onIntegrationChange,
}: {
  organizationId: string;
  onIntegrationChange?: () => void | Promise<void>;
}) {
  return (
    <OsintProviderCard
      organizationId={organizationId}
      providerId="greynoise"
      name="GreyNoise"
      description="RIOT and internet-noise context for external IPs (badge only — not verdict)"
      icon={GreyNoiseLogo}
      fields={GN_FIELDS}
      communityAutoEnrichGuard
      onIntegrationChange={onIntegrationChange}
    />
  );
}

export function GreyNoiseOsintDialog({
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
  const base = `/api/organizations/${organizationId}/integrations/osint/greynoise`;
  const routes = {
    status: `${base}/`,
    test: `${base}/test/`,
    save: `${base}/`,
  };
  return (
    <OsintProviderDialog
      providerId="greynoise"
      name="GreyNoise"
      description="Community keys have about 50 lookups per week. Results are cached aggressively (48h). RIOT/noise tags are context only — they never auto-clear Leads."
      fields={GN_FIELDS}
      routes={routes}
      open={open}
      onOpenChange={onOpenChange}
      communityAutoEnrichGuard
      onIntegrationChange={onIntegrationChange}
    />
  );
}

export type GreyNoiseIntegrationStatus = OsintIntegrationStatus;