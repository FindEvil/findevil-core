export interface System {
  id: number;
  name: string;
  hostname?: string;
  folder_path?: string;
  system_name_for_es?: string;
  os: string;
  ip_address: string;
  assigned_analyst: string;
  status: string;
  processing_progress: number;
  organization_id?: number;
  discovered_network_entities?: NetworkEntity[];
  is_domain_controller?: boolean;
  system_type?: 'workstation' | 'server' | 'domain_controller' | 'unknown';
}

export interface Organization {
  id: number;
  name: string;
  /** Value stored as `case_name` in Elasticsearch (folder path segment; use for ES queries). */
  organization_name_for_es?: string;
  description: string;
  created_at: string;
  last_updated: string;
  setup_completed_at?: string | null;
  setup_state?: {
    integrations_skipped?: boolean;
    storage_skipped?: boolean;
    storage_provider?: string | null;
    connected_integrations?: string[];
  };
  falcon_configured?: boolean;
  storage_configured?: boolean;
  storage_provider?: string | null;
  systems: System[];
}

export interface NetworkEntity {
  hostname: string;
  type: 'domain_controller' | 'dns_server' | 'dhcp_server' | 'network' | 'vpn_network';
  ip_addresses: string[];
  source: 'registry' | 'evtx';
  confidence: 'high' | 'medium' | 'low';
  first_seen: string;
  last_seen: string;
  discovery_count?: number;
  source_systems?: number[];
  subnet_info?: {
    network: string;
    broadcast: string;
    cidr: string;
    host_count: number;
    usable_hosts: number;
    subnet_mask: string;
  };
  gateway_ips?: string[];
}

export interface NetworkServiceItem {
  name: string;
  port?: string | null;
  protocol?: string | null;
  direction?: string;
  app_path?: string | null;
  profile?: string | null;
  source: string;
  category?: string;
}

export interface NetworkApplicationItem {
  name: string;
  vendor?: string | null;
  version?: string | null;
  path?: string | null;
  source: string;
  network_active?: boolean;
  bytes_sent?: number;
  bytes_received?: number;
  category?: string;
}

export interface NetworkRiskSummary {
  detection_count: number;
  lead_count: number;
  max_severity: 'none' | 'low' | 'medium' | 'high' | 'critical';
  findings: string[];
  leads: string[];
}

export interface NetworkAcquisitionRef {
  id: number;
  name: string;
  hostname?: string;
  created_at?: string | null;
}

export interface NetworkSourceSystemDetail {
  id?: number | null;
  node_id?: string;
  name: string;
}

export interface NetworkInterfaceSummary {
  description: string;
  mac_address?: string | null;
  ip_addresses: string[];
  gateways: string[];
  dns_servers: string[];
  dhcp_server?: string | null;
  dhcp_enabled?: boolean;
}

export interface NetworkNode {
  id: string;
  type: string;
  position: { x: number; y: number };
  data: NetworkNodeData;
  parentId?: string;
  extent?: 'parent';
  className?: string;
  style?: { width: number; height: number };
}

export interface NetworkNodeData {
  hostname: string;
  primary_system_id?: number;
  system_ids?: number[];
  acquisition_count?: number;
  acquisitions?: NetworkAcquisitionRef[];
  ip_addresses: string[];
  all_ip_addresses?: string[];
  public_ips?: string[];
  interfaces?: NetworkInterfaceSummary[];
  is_external?: boolean;
  os_display_name?: string;
  domain?: string;
  is_evidence: boolean;
  confidence: 'high' | 'medium' | 'low';
  system_type?: string;
  is_domain_controller?: boolean;
  node_type: 'system' | 'entity' | 'service' | 'application';
  entity_type?: string;
  discovery_count?: number;
  source_systems?: number[];
  source_system_details?: NetworkSourceSystemDetail[];
  roles?: string[];
  services?: NetworkServiceItem[];
  applications?: NetworkApplicationItem[];
  service_count?: number;
  application_count?: number;
  risk?: NetworkRiskSummary;
  artifact_sources?: string[];
  service_name?: string;
  port?: string | null;
  protocol?: string | null;
  vendor?: string | null;
  category?: string | number;
  network_active?: boolean;
  subnet_info?: {
    network: string;
    broadcast: string;
    cidr: string;
    host_count: number;
    usable_hosts: number;
    subnet_mask: string;
  };
  gateway_ips?: string[];
  profile_guid?: string;
  date_last_connected?: string | null;
}

export interface NetworkEdge {
  id: string;
  source: string;
  target: string;
  type:
    | 'domain_member'
    | 'dns_client'
    | 'network_member'
    | 'dhcp_client'
    | 'vpn_client'
    | 'wan_uplink'
    | 'rdp_session'
    | 'ual_access'
    | 'runs_service'
    | 'has_application';
  label: string;
}

export interface NetworkDiagramData {
  nodes: NetworkNode[];
  edges: NetworkEdge[];
  metadata: {
    organization_id?: number;
    organization_name?: string;
    case_name?: string;
    system_id?: number;
    system_name?: string;
    total_systems?: number;
    raw_systems?: number;
    extracted_systems?: number;
    total_entities?: number;
    merged_count?: number;
    edge_count?: number;
    service_count?: number;
    application_count?: number;
    detection_count?: number;
    lead_count?: number;
    public_ip_hosts?: number;
    deduplicated?: boolean;
    view_type: 'organization' | 'system';
    message?: string;
  };
}
