import type { ComponentType } from "react";
import {
  CarbonBlackLogo,
  CortexXdrLogo,
  CrowdStrikeLogo,
  MicrosoftDefenderLogo,
  SentinelOneLogo,
  VelociraptorLogo,
  VirusTotalLogo,
} from "@/components/SecurityToolLogos";

export interface IntegrationField {
  key: string;
  label: string;
  type: "text" | "password" | "url" | "file";
  placeholder?: string;
  required?: boolean;
  accept?: string;
}

export interface IntegrationCatalogEntry {
  id: string;
  name: string;
  description: string;
  icon: ComponentType<{ className?: string }>;
  category: "edr" | "dfir" | "osint" | "cloud";
  available: boolean;
  fields: IntegrationField[];
  testEndpoint: (orgId: number | string) => string;
  saveEndpoint: (orgId: number | string) => string;
  statusEndpoint?: (orgId: number | string) => string;
}

export const INTEGRATION_CATALOG: IntegrationCatalogEntry[] = [
  {
    id: "crowdstrike-falcon",
    name: "CrowdStrike Falcon",
    description: "EDR platform for endpoint detection and response",
    icon: CrowdStrikeLogo,
    category: "edr",
    available: true,
    fields: [
      {
        key: "api_base_url",
        label: "API base URL",
        type: "url",
        placeholder: "https://api.crowdstrike.com",
        required: true,
      },
      {
        key: "client_id",
        label: "Client ID",
        type: "text",
        required: true,
      },
      {
        key: "client_secret",
        label: "Client secret",
        type: "password",
        required: true,
      },
    ],
    testEndpoint: (orgId) =>
      `/api/organizations/${orgId}/integrations/crowdstrike/test/`,
    saveEndpoint: (orgId) =>
      `/api/organizations/${orgId}/integrations/crowdstrike/`,
    statusEndpoint: (orgId) =>
      `/api/organizations/${orgId}/integrations/crowdstrike/`,
  },
  {
    id: "sentinelone",
    name: "SentinelOne",
    description: "AI-powered endpoint protection",
    icon: SentinelOneLogo,
    category: "edr",
    available: true,
    fields: [
      {
        key: "console_url",
        label: "Console URL",
        type: "url",
        placeholder: "https://usea1-contoso.sentinelone.net",
        required: true,
      },
      {
        key: "api_token",
        label: "API token",
        type: "password",
        required: true,
      },
    ],
    testEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/sentinelone/test/`,
    saveEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/sentinelone/`,
    statusEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/sentinelone/`,
  },
  {
    id: "velociraptor",
    name: "Velociraptor",
    description: "Open-source digital forensics and incident response",
    icon: VelociraptorLogo,
    category: "dfir",
    available: true,
    fields: [
      {
        key: "api_client_yaml",
        label: "API client file (api_client.yaml)",
        type: "file",
        accept: ".yaml,.yml,text/yaml,text/plain",
        required: true,
      },
      {
        key: "velociraptor_org_id",
        label: "Velociraptor org id (optional)",
        type: "text",
        placeholder: "Leave blank for the default org",
        required: false,
      },
    ],
    testEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/velociraptor/test/`,
    saveEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/velociraptor/save/`,
    statusEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/velociraptor/`,
  },
  {
    id: "virustotal",
    name: "VirusTotal",
    description: "OSINT hash reputation for ScriptBlock / FileVault recognition",
    icon: VirusTotalLogo,
    category: "osint",
    available: true,
    fields: [
      {
        key: "api_base_url",
        label: "API base URL",
        type: "url",
        placeholder: "https://www.virustotal.com/api/v3",
        required: false,
      },
      {
        key: "api_key",
        label: "API key",
        type: "password",
        required: true,
      },
    ],
    testEndpoint: (orgId) =>
      `/api/organizations/${orgId}/integrations/virustotal/test/`,
    saveEndpoint: (orgId) =>
      `/api/organizations/${orgId}/integrations/virustotal/`,
    statusEndpoint: (orgId) =>
      `/api/organizations/${orgId}/integrations/virustotal/`,
  },
  {
    id: "microsoft365-bec",
    name: "Microsoft 365",
    description: "Read-only Purview UAL, Entra logs, message trace, and mailbox settings",
    icon: MicrosoftDefenderLogo,
    category: "cloud",
    available: false,
    fields: [],
    testEndpoint: (orgId) =>
      `/api/organizations/${orgId}/integrations/microsoft365-bec/connection-test/`,
    saveEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/microsoft365-bec/`,
    statusEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/microsoft365-bec/`,
  },
  {
    id: "google-workspace-bec",
    name: "Google Workspace",
    description: "Reports API audit logs and Gmail settings via domain-wide delegation",
    icon: MicrosoftDefenderLogo,
    category: "cloud",
    available: false,
    fields: [],
    testEndpoint: (orgId) =>
      `/api/organizations/${orgId}/integrations/google-workspace-bec/connection-test/`,
    saveEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/google-workspace-bec/`,
    statusEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/google-workspace-bec/`,
  },
  {
    id: "microsoft-defender",
    name: "Microsoft Defender",
    description: "Endpoint detection and response",
    icon: MicrosoftDefenderLogo,
    category: "edr",
    available: false,
    fields: [],
    testEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/microsoft-defender/test/`,
    saveEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/microsoft-defender/`,
  },
  {
    id: "carbon-black",
    name: "Carbon Black",
    description: "VMware security platform",
    icon: CarbonBlackLogo,
    category: "edr",
    available: false,
    fields: [],
    testEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/carbon-black/test/`,
    saveEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/carbon-black/`,
  },
  {
    id: "palo-alto-cortex",
    name: "Palo Alto Cortex XDR",
    description: "Extended detection and response",
    icon: CortexXdrLogo,
    category: "edr",
    available: false,
    fields: [],
    testEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/palo-alto-cortex/test/`,
    saveEndpoint: (orgId) => `/api/organizations/${orgId}/integrations/palo-alto-cortex/`,
  },
];

export function getIntegrationById(id: string): IntegrationCatalogEntry | undefined {
  return INTEGRATION_CATALOG.find((entry) => entry.id === id);
}

export function integrationsByCategory(
  category: IntegrationCatalogEntry["category"]
): IntegrationCatalogEntry[] {
  return INTEGRATION_CATALOG.filter((e) => e.category === category);
}
