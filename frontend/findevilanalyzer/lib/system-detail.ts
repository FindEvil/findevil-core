import { apiFetch } from "@/lib/api-client";
import type { HostnameHistoryEntry } from "@/lib/hostname-history";

/** Abort Host detail refresh so a hung GET cannot blank the sidebar. */
export const SYSTEM_DETAIL_FETCH_TIMEOUT_MS = 8_000;

export interface NetworkInterfaceInfo {
  guid?: string;
  description?: string;
  mac_address?: string;
  ip_addresses?: string[];
  dhcp_ip_addresses?: string[];
  subnet_masks?: string[];
  default_gateways?: string[];
  dns_servers?: string[];
  dhcp_enabled?: boolean;
}

export interface HostDomainInfo {
  domain?: string;
  workgroup?: string;
  dns_domain?: string;
  netbios_domain?: string;
  dhcp_domain?: string;
  distinguished_name?: string;
  domain_controller?: string;
  is_domain_joined?: boolean;
}

export interface SystemInfoResponse {
  name?: string;
  hostname?: string;
  folder_path?: string;
  system_name_for_es?: string;
  organization_id?: number;
  agent_status?: "online" | "offline" | "unknown" | "no_agent";
  agent_status_label?: string;
  pipeline_status_label?: string;
  os?: string;
  os_display_name?: string;
  os_version?: string;
  domain?: string;
  domain_info?: HostDomainInfo;
  is_domain_controller?: boolean;
  ip_addresses?: string[];
  network_interfaces?: NetworkInterfaceInfo[];
  system_info_source?: string;
  system_metadata?: Record<string, unknown> | null;
  edr_platform?: string;
  edr_status?: string;
  edr_last_seen?: string;
  antivirus?: string;
  hostname_history?: HostnameHistoryEntry[];
  has_file_listing?: boolean;
}

export type KnownHostRow = {
  name?: string;
  hostname?: string;
  folder_path?: string;
  system_name_for_es?: string;
  organization_id?: number;
  agent_status?: "online" | "offline" | "unknown" | "no_agent";
  agent_status_label?: string;
  pipeline_status_label?: string;
  os?: string;
  os_display_name?: string;
  os_version?: string;
  domain?: string;
  domain_info?: HostDomainInfo;
  is_domain_controller?: boolean;
  ip_addresses?: string[];
  ip_address?: string;
  network_interfaces?: NetworkInterfaceInfo[];
  system_info_source?: string;
  system_metadata?: Record<string, unknown> | null;
  hostname_history?: HostnameHistoryEntry[];
};

export function hostInfoFromKnownRow(
  row: KnownHostRow | null | undefined,
  fallbackName?: string
): SystemInfoResponse {
  const ips =
    row?.ip_addresses && row.ip_addresses.length > 0
      ? row.ip_addresses
      : row?.ip_address
        ? [row.ip_address]
        : undefined;
  const name = (row?.name || fallbackName || "").trim() || undefined;
  const hostname = (row?.hostname || name || "").trim() || undefined;
  return {
    name,
    hostname,
    folder_path: row?.folder_path,
    system_name_for_es: row?.system_name_for_es,
    organization_id: row?.organization_id,
    os: row?.os,
    os_display_name: row?.os_display_name,
    os_version: row?.os_version,
    domain: row?.domain,
    domain_info: row?.domain_info,
    is_domain_controller: row?.is_domain_controller,
    ip_addresses: ips,
    network_interfaces: row?.network_interfaces,
    system_info_source: row?.system_info_source,
    system_metadata: row?.system_metadata,
    hostname_history: row?.hostname_history,
    agent_status: row?.agent_status,
    agent_status_label: row?.agent_status_label,
    pipeline_status_label: row?.pipeline_status_label,
  };
}

export function resolveSystemEsName(
  info?: {
    system_name_for_es?: string | null;
    folder_path?: string | null;
    hostname?: string | null;
    name?: string | null;
  } | null,
  fallbackName?: string | null
): string {
  return (
    info?.system_name_for_es ||
    info?.folder_path ||
    info?.hostname ||
    info?.name ||
    fallbackName ||
    ""
  ).trim();
}

export class SystemDetailFetchError extends Error {
  constructor(
    message: string,
    readonly aborted: boolean
  ) {
    super(message);
    this.name = "SystemDetailFetchError";
  }
}

export async function fetchSystemDetail(
  systemId: number,
  options?: { timeoutMs?: number; signal?: AbortSignal }
): Promise<SystemInfoResponse> {
  const timeoutMs = options?.timeoutMs ?? SYSTEM_DETAIL_FETCH_TIMEOUT_MS;
  const controller = new AbortController();
  const onParentAbort = () => controller.abort();
  options?.signal?.addEventListener("abort", onParentAbort);
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await apiFetch(`/api/systems/${systemId}/`, {
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new SystemDetailFetchError(
        `Host detail request failed (${response.status})`,
        false
      );
    }
    return (await response.json()) as SystemInfoResponse;
  } catch (error) {
    if (error instanceof SystemDetailFetchError) {
      throw error;
    }
    const aborted =
      controller.signal.aborted ||
      (error instanceof DOMException && error.name === "AbortError");
    throw new SystemDetailFetchError(
      aborted ? "Host detail request timed out" : "Host detail request failed",
      aborted
    );
  } finally {
    clearTimeout(timer);
    options?.signal?.removeEventListener("abort", onParentAbort);
  }
}
