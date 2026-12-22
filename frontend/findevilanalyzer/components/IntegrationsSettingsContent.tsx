"use client";

import type { ComponentType } from "react";
import { Globe } from "lucide-react";
import {
  CarbonBlackLogo,
  CortexXdrLogo,
  CrowdStrikeLogo,
  MicrosoftDefenderLogo,
  SentinelOneLogo,
  VelociraptorLogo,
  VirusTotalLogo,
  GreyNoiseLogo,
} from "@/components/SecurityToolLogos";
import { CrowdStrikeFalconCaseCard } from "@/components/CrowdStrikeFalconCaseIntegration";
import { SentinelOneCaseCard } from "@/components/SentinelOneCaseIntegration";
import { VelociraptorCaseCard } from "@/components/VelociraptorCaseIntegration";
import { GreyNoiseOsintCard } from "@/components/GreyNoiseOsintIntegration";
import { IpinfoOsintCard } from "@/components/IpinfoOsintIntegration";
import { VirusTotalOsintCard } from "@/components/VirusTotalOsintIntegration";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  IntegrationProviderCard,
  IntegrationSection,
} from "@/components/IntegrationProviderCard";
import { integrationsByCategory } from "@/lib/integration-catalog";

export interface IntegrationConfig {
  id: string;
  name: string;
  description: string;
  icon: ComponentType<{ className?: string }>;
  section?: "edr" | "osint";
  available?: boolean;
}

export const INTEGRATIONS: IntegrationConfig[] = [
  {
    id: "crowdstrike-falcon",
    name: "CrowdStrike Falcon",
    description: "EDR platform for endpoint detection and response",
    icon: CrowdStrikeLogo,
    section: "edr",
    available: true,
  },
  {
    id: "virustotal",
    name: "VirusTotal",
    description: "OSINT hash reputation for ScriptBlock / FileVault recognition",
    icon: VirusTotalLogo,
    section: "osint",
    available: true,
  },
  {
    id: "ipinfo",
    name: "IPinfo",
    description: "Local Lite MMDB ASN/geo with optional REST VPN/proxy/hosting fields",
    icon: Globe,
    section: "osint",
    available: true,
  },
  {
    id: "greynoise",
    name: "GreyNoise",
    description: "RIOT and internet-noise context for external IPs",
    icon: GreyNoiseLogo,
    section: "osint",
    available: true,
  },
  {
    id: "sentinelone",
    name: "SentinelOne",
    description: "AI-powered endpoint protection",
    icon: SentinelOneLogo,
    section: "edr",
    available: true,
  },
  {
    id: "velociraptor",
    name: "Velociraptor",
    description: "Open-source digital forensics and incident response",
    icon: VelociraptorLogo,
    section: "edr",
    available: true,
  },
  {
    id: "microsoft-defender",
    name: "Microsoft Defender",
    description: "Endpoint detection and response",
    icon: MicrosoftDefenderLogo,
    section: "edr",
    available: false,
  },
  {
    id: "carbon-black",
    name: "Carbon Black",
    description: "VMware security platform",
    icon: CarbonBlackLogo,
    section: "edr",
    available: false,
  },
  {
    id: "palo-alto-cortex",
    name: "Palo Alto Cortex XDR",
    description: "Extended detection and response",
    icon: CortexXdrLogo,
    section: "edr",
    available: false,
  },
];

export interface IntegrationsSettingsContentProps {
  caseId?: string;
  onConnect?: () => void;
  onFalconSyncComplete?: () => void | Promise<void>;
}

export function IntegrationsSettingsContent({
  caseId,
  onConnect,
  onFalconSyncComplete,
}: IntegrationsSettingsContentProps) {
  const handleConnect = onConnect ?? (() => {});
  const availableEdr = INTEGRATIONS.filter(
    (i) => i.section !== "osint" && i.available !== false
  );
  const upcomingEdr = INTEGRATIONS.filter(
    (i) => i.section !== "osint" && i.available === false
  );
  const osint = INTEGRATIONS.filter((i) => i.section === "osint");
  const cloudProductivity = integrationsByCategory("cloud");

  return (
    <div className="flex flex-col gap-8">
      <IntegrationSection
        title="EDR & DFIR"
        description={
          caseId
            ? "Click a card to connect or manage an endpoint integration."
            : "Connect security tools from Organization → Settings."
        }
        gridClassName="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3"
      >
        {availableEdr.map((integration) => {
          if (caseId && integration.id === "crowdstrike-falcon") {
            return (
              <CrowdStrikeFalconCaseCard
                key={integration.id}
                caseId={caseId}
                onSyncComplete={onFalconSyncComplete}
              />
            );
          }
          if (caseId && integration.id === "sentinelone") {
            return (
              <SentinelOneCaseCard
                key={integration.id}
                caseId={caseId}
                onSyncComplete={onFalconSyncComplete}
              />
            );
          }
          if (caseId && integration.id === "velociraptor") {
            return (
              <VelociraptorCaseCard
                key={integration.id}
                caseId={caseId}
              />
            );
          }
          return (
            <IntegrationProviderCard
              key={integration.id}
              name={integration.name}
              description={integration.description}
              icon={integration.icon}
              status={
                integration.available === false ? "unavailable" : "not_connected"
              }
              idleActionLabel="Connect"
              onAction={handleConnect}
            />
          );
        })}
      </IntegrationSection>

      <IntegrationSection
        title="OSINT & Threat Intelligence"
        description="Reputation lookups for hashes found in FileVault and triage (hash only — no evidence upload)."
        gridClassName="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3"
      >
        {osint.map((integration) => {
          if (caseId && integration.id === "virustotal") {
            return (
              <VirusTotalOsintCard
                key={integration.id}
                organizationId={caseId}
              />
            );
          }
          if (caseId && integration.id === "ipinfo") {
            return (
              <IpinfoOsintCard
                key={integration.id}
                organizationId={caseId}
              />
            );
          }
          if (caseId && integration.id === "greynoise") {
            return (
              <GreyNoiseOsintCard
                key={integration.id}
                organizationId={caseId}
              />
            );
          }
          return (
            <IntegrationProviderCard
              key={integration.id}
              name={integration.name}
              description={integration.description}
              icon={integration.icon}
              status={
                integration.available === false ? "unavailable" : "not_connected"
              }
              idleActionLabel="Connect"
              onAction={handleConnect}
            />
          );
        })}
      </IntegrationSection>

      {cloudProductivity.length > 0 && (
        <IntegrationSection
          title="Cloud productivity"
          description="Read-only email and identity audit connectors for Microsoft 365 and Google Workspace."
          gridClassName="grid grid-cols-1 gap-3 sm:grid-cols-2"
        >
          {cloudProductivity.map((entry) => {
            const Icon = entry.icon;
            return (
              <Card
                key={entry.id}
                className="flex h-full flex-col bg-muted/10 opacity-75"
              >
                <CardHeader className="p-4 pb-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border/60 bg-background/60 shadow-sm">
                      <Icon className="size-4" />
                    </div>
                    <Badge
                      variant="secondary"
                      className="w-fit shrink-0 whitespace-nowrap text-[11px]"
                    >
                      Coming soon
                    </Badge>
                  </div>
                  <CardTitle className="mt-2.5 text-sm font-semibold leading-snug">
                    {entry.name}
                  </CardTitle>
                </CardHeader>
                <CardContent className="px-4 pb-4 pt-0">
                  <CardDescription className="text-xs leading-relaxed">
                    {entry.description}
                  </CardDescription>
                </CardContent>
              </Card>
            );
          })}
        </IntegrationSection>
      )}

      {upcomingEdr.length > 0 && (
        <div className="flex flex-col gap-3">
          <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
            More connectors coming soon
          </span>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            {upcomingEdr.map((integration) => {
              const Icon = integration.icon;
              return (
                <Card
                  key={integration.id}
                  className="flex h-full flex-col bg-muted/10 opacity-75"
                >
                  <CardHeader className="p-4 pb-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border/60 bg-background/60 shadow-sm">
                        <Icon className="size-4" />
                      </div>
                      <Badge
                        variant="secondary"
                        className="w-fit shrink-0 whitespace-nowrap text-[11px]"
                      >
                        Coming soon
                      </Badge>
                    </div>
                    <CardTitle className="mt-2.5 text-sm font-semibold leading-snug">
                      {integration.name}
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="px-4 pb-4 pt-0">
                    <CardDescription className="text-xs leading-relaxed">
                      {integration.description}
                    </CardDescription>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
