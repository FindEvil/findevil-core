import type { ComponentType, SVGProps } from 'react';
import {
  AppWindow,
  Cog,
  Database,
  Globe,
  HardDrive,
  Laptop,
  Lock,
  Network,
  Server,
  Shield,
  Wifi,
  type LucideIcon,
} from 'lucide-react';
import { DnsIcon } from '@/components/icons/DnsIcon';
import { NetworkEdge, NetworkNode, NetworkNodeData } from '@/types/Case';

export type LayoutMode = 'architecture' | 'topology' | 'grouped';

export const NODE_WIDTH = 236;
export const NODE_HEIGHT = 84;
const NODE_GAP_X = 22;
const NODE_GAP_Y = 20;
const GROUP_PADDING = 22;
const GROUP_HEADER = 42;
const GROUP_GAP = 54;
const TIER_GAP_Y = 86;
const MAX_COLS_TOPOLOGY = 5;

function getNodeGroup(
  node: NetworkNode
): 'perimeter' | 'domain_controller' | 'infrastructure' | 'server' | 'workstation' | 'software' {
  const type = node.type;
  const roles = node.data?.roles || [];
  const entityType = node.data?.entity_type;

  if (type === 'internet' || type === 'vpn_network' || node.data?.is_external) {
    return 'perimeter';
  }
  if (type === 'domain_controller' || roles.includes('domain_controller')) {
    return 'domain_controller';
  }
  if (type === 'service' || type === 'application') {
    return 'software';
  }
  if (type === 'server' || roles.includes('server')) {
    return 'server';
  }
  if (
    ['dns_server', 'dhcp_server', 'network', 'infrastructure'].includes(type || entityType || '')
  ) {
    return 'infrastructure';
  }
  return 'workstation';
}

function layoutTierRows(
  tierNodes: NetworkNode[],
  startY: number,
  maxCols: number = MAX_COLS_TOPOLOGY
): { positioned: NetworkNode[]; nextY: number } {
  if (tierNodes.length === 0) {
    return { positioned: [], nextY: startY };
  }
  const cols = Math.min(tierNodes.length, maxCols);
  const rows = Math.ceil(tierNodes.length / cols);
  const positioned: NetworkNode[] = [];

  for (let r = 0; r < rows; r++) {
    const rowSlice = tierNodes.slice(r * cols, (r + 1) * cols);
    const rowWidth =
      rowSlice.length * NODE_WIDTH + Math.max(0, rowSlice.length - 1) * NODE_GAP_X;
    const rowStartX = -rowWidth / 2;
    const y = startY + r * (NODE_HEIGHT + NODE_GAP_Y);

    rowSlice.forEach((node, c) => {
      positioned.push({
        ...node,
        parentId: undefined,
        extent: undefined,
        position: {
          x: rowStartX + c * (NODE_WIDTH + NODE_GAP_X),
          y,
        },
      });
    });
  }

  const tierHeight = rows * NODE_HEIGHT + Math.max(0, rows - 1) * NODE_GAP_Y;
  return { positioned, nextY: startY + tierHeight + TIER_GAP_Y };
}

function sortNodesForReadability(list: NetworkNode[], degree: Map<string, number>): NetworkNode[] {
  return [...list].sort((a, b) => {
    const riskA = (a.data?.risk?.detection_count || 0) + (a.data?.risk?.lead_count || 0);
    const riskB = (b.data?.risk?.detection_count || 0) + (b.data?.risk?.lead_count || 0);
    if (riskB !== riskA) return riskB - riskA;
    const degDiff = (degree.get(b.id) || 0) - (degree.get(a.id) || 0);
    if (degDiff !== 0) return degDiff;
    return (a.data?.hostname || a.id).localeCompare(b.data?.hostname || b.id);
  });
}

/**
 * Compute deterministic, collision-free positions for nodes in:
 * - 'architecture': Perimeter (Internet/External/VPN) -> Core Services & DC -> Subnet Containers with hosts nested inside
 * - 'topology': Hierarchical tier rows
 * - 'grouped': Role-clustered groups
 */
export function layoutNodes(
  nodes: NetworkNode[],
  edges: NetworkEdge[],
  mode: LayoutMode = 'architecture'
): NetworkNode[] {
  const degree = new Map<string, number>();
  for (const edge of edges) {
    degree.set(edge.source, (degree.get(edge.source) || 0) + 1);
    degree.set(edge.target, (degree.get(edge.target) || 0) + 1);
  }

  if (mode === 'architecture') {
    const result: NetworkNode[] = [];
    const subnetEntities = new Map<string, NetworkNode>();
    for (const node of nodes) {
      if (node.type === 'network') {
        subnetEntities.set(node.id, node);
      }
    }

    // Map each endpoint (workstation/server) to its primary corporate subnet
    const hostToSubnet = new Map<string, string>();
    for (const edge of edges) {
      if (edge.type === 'network_member') {
        if (subnetEntities.has(edge.target) && !hostToSubnet.has(edge.source)) {
          hostToSubnet.set(edge.source, edge.target);
        } else if (subnetEntities.has(edge.source) && !hostToSubnet.has(edge.target)) {
          hostToSubnet.set(edge.target, edge.source);
        }
      }
    }

    const perimeterNodes = sortNodesForReadability(
      nodes.filter(
        (n) =>
          n.type !== 'group' &&
          (n.type === 'internet' || n.type === 'vpn_network' || Boolean(n.data?.is_external))
      ),
      degree
    );
    const coreNodes = sortNodesForReadability(
      nodes.filter(
        (n) =>
          n.type !== 'group' &&
          !n.data?.is_external &&
          ['domain_controller', 'dns_server', 'dhcp_server', 'infrastructure'].includes(n.type)
      ),
      degree
    );
    const hostNodes = sortNodesForReadability(
      nodes.filter((n) => n.type === 'workstation' || n.type === 'server'),
      degree
    );
    const softwareNodes = sortNodesForReadability(
      nodes.filter((n) => n.type === 'service' || n.type === 'application'),
      degree
    );

    let currentY = 0;
    if (perimeterNodes.length > 0) {
      const { positioned, nextY } = layoutTierRows(perimeterNodes, currentY, 4);
      result.push(...positioned);
      currentY = nextY;
    }

    if (coreNodes.length > 0) {
      const { positioned, nextY } = layoutTierRows(coreNodes, currentY, 5);
      result.push(...positioned);
      currentY = nextY;
    }

    // Build Subnet Zone containers directly from discovered network entities (no duplicate child subnet cards!)
    const zoneBuckets = new Map<
      string,
      { label: string; subtitle?: string; subnetNode?: NetworkNode; members: NetworkNode[] }
    >();

    // Seed every subnet entity so even subnets with 0 evidence hosts still appear as network segments
    for (const [subId, subNode] of subnetEntities.entries()) {
      const gw = subNode.data?.gateway_ips?.[0];
      const usable = subNode.data?.subnet_info?.usable_hosts;
      const metaParts = [
        gw ? `GW ${gw}` : null,
        typeof usable === 'number' ? `${usable} IPs` : null,
      ].filter(Boolean);
      zoneBuckets.set(subId, {
        label: `Subnet ${subNode.data.hostname}`,
        subtitle: metaParts.join(' · '),
        subnetNode: subNode,
        members: [],
      });
    }

    for (const host of hostNodes) {
      const subnetId = hostToSubnet.get(host.id);
      if (subnetId && zoneBuckets.has(subnetId)) {
        zoneBuckets.get(subnetId)!.members.push(host);
      } else {
        const remoteKey = 'zone-remote';
        const existing = zoneBuckets.get(remoteKey) || {
          label: 'Remote / Direct Networks',
          subtitle: 'No corporate CIDR matched',
          members: [],
        };
        existing.members.push(host);
        zoneBuckets.set(remoteKey, existing);
      }
    }

    // Order subnets with most hosts first, Remote/Direct last
    const orderedZones = [...zoneBuckets.entries()].sort((a, b) => {
      if (a[0] === 'zone-remote') return 1;
      if (b[0] === 'zone-remote') return -1;
      return b[1].members.length - a[1].members.length;
    });

    // Compute zone widths first so the whole row centers around x=0
    const zoneSpecs = orderedZones.map(([zoneKey, bucket]) => {
      const cols = Math.min(3, Math.max(1, Math.ceil(Math.sqrt(Math.max(1, bucket.members.length)))));
      const rows = Math.max(1, Math.ceil(bucket.members.length / cols));
      const groupWidth = Math.max(
        280,
        cols * NODE_WIDTH + Math.max(0, cols - 1) * NODE_GAP_X + GROUP_PADDING * 2
      );
      const groupHeight =
        rows * NODE_HEIGHT +
        Math.max(0, rows - 1) * NODE_GAP_Y +
        GROUP_HEADER +
        14 +
        GROUP_PADDING * 2;
      return { zoneKey, bucket, cols, groupWidth, groupHeight };
    });

    const totalZonesWidth =
      zoneSpecs.reduce((acc, z) => acc + z.groupWidth, 0) +
      Math.max(0, zoneSpecs.length - 1) * GROUP_GAP;
    let zoneX = -totalZonesWidth / 2;
    let maxZoneHeight = 0;

    for (const { zoneKey, bucket, cols, groupWidth, groupHeight } of zoneSpecs) {
      const groupId = bucket.subnetNode ? bucket.subnetNode.id : `group-${zoneKey}`;
      maxZoneHeight = Math.max(maxZoneHeight, groupHeight);

      result.push({
        id: groupId,
        type: 'group',
        position: { x: zoneX, y: currentY },
        className: '!bg-transparent !border-0 !p-0',
        data: {
          ...(bucket.subnetNode?.data || {}),
          hostname: bucket.label,
          label: bucket.label,
          subtitle: bucket.subtitle,
          count: bucket.members.length,
          width: groupWidth,
          height: groupHeight,
          is_subnet_zone: Boolean(bucket.subnetNode),
        } as unknown as NetworkNodeData,
        style: { width: groupWidth, height: groupHeight },
      });

      bucket.members.forEach((member, i) => {
        const col = i % cols;
        const row = Math.floor(i / cols);
        const contentWidth = cols * NODE_WIDTH + Math.max(0, cols - 1) * NODE_GAP_X;
        const leftOffset = Math.max(GROUP_PADDING, (groupWidth - contentWidth) / 2);
        result.push({
          ...member,
          parentId: groupId,
          extent: 'parent',
          position: {
            x: leftOffset + col * (NODE_WIDTH + NODE_GAP_X),
            y: GROUP_HEADER + 14 + GROUP_PADDING + row * (NODE_HEIGHT + NODE_GAP_Y),
          },
        });
      });

      zoneX += groupWidth + GROUP_GAP;
    }

    if (softwareNodes.length > 0) {
      const swStartY = currentY + (maxZoneHeight > 0 ? maxZoneHeight + GROUP_GAP : 0);
      const { positioned } = layoutTierRows(softwareNodes, swStartY, 5);
      result.push(...positioned);
    }

    return result;
  }

  const byGroup: Record<string, NetworkNode[]> = {
    perimeter: [],
    domain_controller: [],
    infrastructure: [],
    server: [],
    workstation: [],
    software: [],
  };

  for (const node of nodes) {
    if (node.type === 'group') continue;
    byGroup[getNodeGroup(node)].push(node);
  }

  for (const key of Object.keys(byGroup)) {
    byGroup[key] = sortNodesForReadability(byGroup[key], degree);
  }

  if (mode === 'topology') {
    const result: NetworkNode[] = [];
    let currentY = 0;
    const tierOrder = [
      'perimeter',
      'domain_controller',
      'infrastructure',
      'server',
      'workstation',
      'software',
    ] as const;

    for (const key of tierOrder) {
      const { positioned, nextY } = layoutTierRows(byGroup[key], currentY);
      result.push(...positioned);
      currentY = nextY;
    }
    return result;
  }

  // Clustered 'grouped' mode
  const groupLabels: Record<string, string> = {
    perimeter: 'Perimeter & External',
    domain_controller: 'Domain Controllers',
    infrastructure: 'Core Infrastructure',
    server: 'Servers',
    workstation: 'Workstations',
    software: 'Services & Applications',
  };

  const result: NetworkNode[] = [];
  let currentY = 0;

  const topBlocks = [
    { key: 'perimeter', members: byGroup.perimeter },
    { key: 'domain_controller', members: byGroup.domain_controller },
  ].filter((g) => g.members.length > 0);

  if (topBlocks.length > 0) {
    let topX = 0;
    let maxTopH = 0;
    for (const { key, members } of topBlocks) {
      const groupId = `group-${key}`;
      const cols = Math.min(members.length, 4);
      const rows = Math.ceil(members.length / cols);
      const groupWidth =
        cols * NODE_WIDTH + Math.max(0, cols - 1) * NODE_GAP_X + GROUP_PADDING * 2;
      const groupHeight =
        rows * NODE_HEIGHT +
        Math.max(0, rows - 1) * NODE_GAP_Y +
        GROUP_HEADER +
        GROUP_PADDING * 2;
      maxTopH = Math.max(maxTopH, groupHeight);

      result.push({
        id: groupId,
        type: 'group',
        position: { x: topX, y: 0 },
        className: '!bg-transparent !border-0 !p-0',
        data: {
          hostname: groupLabels[key],
          label: groupLabels[key],
          count: members.length,
          width: groupWidth,
          height: groupHeight,
        } as unknown as NetworkNodeData,
        style: { width: groupWidth, height: groupHeight },
      });

      members.forEach((node, i) => {
        const col = i % cols;
        const row = Math.floor(i / cols);
        result.push({
          ...node,
          parentId: groupId,
          extent: 'parent',
          position: {
            x: GROUP_PADDING + col * (NODE_WIDTH + NODE_GAP_X),
            y: GROUP_HEADER + GROUP_PADDING + row * (NODE_HEIGHT + NODE_GAP_Y),
          },
        });
      });
      topX += groupWidth + GROUP_GAP;
    }
    currentY = maxTopH + GROUP_GAP;
  }

  const row2Keys = ['infrastructure', 'server', 'workstation'] as const;
  let bottomX = 0;
  let maxRow2Height = 0;

  for (const key of row2Keys) {
    const members = byGroup[key];
    if (members.length === 0) continue;
    const groupId = `group-${key}`;
    const cols = Math.min(4, Math.max(2, Math.ceil(Math.sqrt(members.length))));
    const rows = Math.ceil(members.length / cols);
    const groupWidth =
      cols * NODE_WIDTH + Math.max(0, cols - 1) * NODE_GAP_X + GROUP_PADDING * 2;
    const groupHeight =
      rows * NODE_HEIGHT +
      Math.max(0, rows - 1) * NODE_GAP_Y +
      GROUP_HEADER +
      GROUP_PADDING * 2;

    maxRow2Height = Math.max(maxRow2Height, groupHeight);

    result.push({
      id: groupId,
      type: 'group',
      position: { x: bottomX, y: currentY },
      className: '!bg-transparent !border-0 !p-0',
      data: {
        hostname: groupLabels[key],
        label: groupLabels[key],
        count: members.length,
        width: groupWidth,
        height: groupHeight,
      } as unknown as NetworkNodeData,
      style: { width: groupWidth, height: groupHeight },
    });

    members.forEach((node, i) => {
      const col = i % cols;
      const row = Math.floor(i / cols);
      result.push({
        ...node,
        parentId: groupId,
        extent: 'parent',
        position: {
          x: GROUP_PADDING + col * (NODE_WIDTH + NODE_GAP_X),
          y: GROUP_HEADER + GROUP_PADDING + row * (NODE_HEIGHT + NODE_GAP_Y),
        },
      });
    });

    bottomX += groupWidth + GROUP_GAP;
  }

  if (byGroup.software.length > 0) {
    const members = byGroup.software;
    const groupId = 'group-software';
    const row3Y = currentY + (maxRow2Height > 0 ? maxRow2Height + GROUP_GAP : 0);
    const cols = Math.min(5, Math.max(2, Math.ceil(Math.sqrt(members.length))));
    const rows = Math.ceil(members.length / cols);
    const groupWidth =
      cols * NODE_WIDTH + Math.max(0, cols - 1) * NODE_GAP_X + GROUP_PADDING * 2;
    const groupHeight =
      rows * NODE_HEIGHT +
      Math.max(0, rows - 1) * NODE_GAP_Y +
      GROUP_HEADER +
      GROUP_PADDING * 2;

    result.push({
      id: groupId,
      type: 'group',
      position: { x: 0, y: row3Y },
      className: '!bg-transparent !border-0 !p-0',
      data: {
        hostname: groupLabels.software,
        label: groupLabels.software,
        count: members.length,
        width: groupWidth,
        height: groupHeight,
      } as unknown as NetworkNodeData,
      style: { width: groupWidth, height: groupHeight },
    });

    members.forEach((node, i) => {
      const col = i % cols;
      const row = Math.floor(i / cols);
      result.push({
        ...node,
        parentId: groupId,
        extent: 'parent',
        position: {
          x: GROUP_PADDING + col * (NODE_WIDTH + NODE_GAP_X),
          y: GROUP_HEADER + GROUP_PADDING + row * (NODE_HEIGHT + NODE_GAP_Y),
        },
      });
    });
  }

  return result;
}

type NodeIconComponent = LucideIcon | ComponentType<SVGProps<SVGSVGElement>>;

export function getNodeIcon(nodeType: string): NodeIconComponent {
  const iconMap: Record<string, NodeIconComponent> = {
    workstation: Laptop,
    server: Server,
    domain_controller: HardDrive,
    dns_server: DnsIcon,
    dhcp_server: Wifi,
    network: Network,
    vpn_network: Lock,
    internet: Globe,
    infrastructure: Shield,
    service: Cog,
    application: AppWindow,
    default: Database,
  };

  return iconMap[nodeType] || iconMap.default;
}

export function getNodeColor(nodeType: string, isEvidence: boolean = true): string {
  if (!isEvidence) {
    const entityColors: Record<string, string> = {
      domain_controller: 'text-purple-400',
      dns_server: 'text-sky-400',
      dhcp_server: 'text-emerald-400',
      network: 'text-cyan-400',
      vpn_network: 'text-amber-400',
      internet: 'text-sky-300',
      service: 'text-indigo-400',
      application: 'text-pink-400',
      infrastructure: 'text-slate-400',
    };
    return entityColors[nodeType] || 'text-slate-400';
  }

  const systemColors: Record<string, string> = {
    workstation: 'text-blue-400',
    server: 'text-orange-400',
    domain_controller: 'text-purple-400',
  };

  return systemColors[nodeType] || 'text-slate-400';
}

export function getNodeAccentClass(nodeType: string): string {
  const accents: Record<string, string> = {
    workstation: 'border-l-blue-500',
    server: 'border-l-orange-500',
    domain_controller: 'border-l-purple-500',
    dns_server: 'border-l-sky-500',
    dhcp_server: 'border-l-emerald-500',
    network: 'border-l-cyan-500',
    vpn_network: 'border-l-amber-500',
    internet: 'border-l-sky-400',
    service: 'border-l-indigo-500',
    application: 'border-l-pink-500',
  };
  return accents[nodeType] || 'border-l-slate-500';
}

export function getNodeBackgroundColor(nodeType: string, isEvidence: boolean = true): string {
  if (!isEvidence) {
    const entityBgColors: Record<string, string> = {
      domain_controller: 'bg-card/95 border-purple-500/40',
      dns_server: 'bg-card/95 border-sky-500/40',
      dhcp_server: 'bg-card/95 border-emerald-500/40',
      network: 'bg-card/95 border-cyan-500/40',
      vpn_network: 'bg-card/95 border-amber-500/40',
      internet: 'bg-sky-950/40 border-sky-400/50',
      service: 'bg-card/95 border-indigo-500/40',
      application: 'bg-card/95 border-pink-500/35',
      infrastructure: 'bg-card/95 border-border',
    };
    return entityBgColors[nodeType] || 'bg-card/95 border-border';
  }

  const systemBgColors: Record<string, string> = {
    workstation: 'bg-card/95 border-border',
    server: 'bg-card/95 border-orange-500/40',
    domain_controller: 'bg-card/95 border-purple-500/50',
  };

  return systemBgColors[nodeType] || 'bg-card/95 border-border';
}

export function getEdgeStyle(edgeType: string): {
  stroke: string;
  strokeDasharray?: string;
  strokeWidth: number;
} {
  const edgeStyles: Record<
    string,
    { stroke: string; strokeDasharray?: string; strokeWidth: number }
  > = {
    domain_member: { stroke: '#a855f7', strokeWidth: 2 },
    dns_client: { stroke: '#38bdf8', strokeDasharray: '5,4', strokeWidth: 1.5 },
    network_member: { stroke: '#22d3ee', strokeWidth: 1.75 },
    dhcp_client: { stroke: '#10b981', strokeDasharray: '4,4', strokeWidth: 1.5 },
    vpn_client: { stroke: '#f59e0b', strokeDasharray: '6,4', strokeWidth: 1.75 },
    wan_uplink: { stroke: '#0ea5e9', strokeDasharray: '5,4', strokeWidth: 1.75 },
    rdp_session: { stroke: '#f43f5e', strokeWidth: 2.25 },
    ual_access: { stroke: '#fb923c', strokeWidth: 2 },
    runs_service: { stroke: '#818cf8', strokeDasharray: '3,3', strokeWidth: 1.5 },
    has_application: { stroke: '#ec4899', strokeDasharray: '2,4', strokeWidth: 1.25 },
  };

  return edgeStyles[edgeType] || { stroke: '#64748b', strokeWidth: 1.5 };
}

export function getEdgeTypeDisplayName(edgeType: string): string {
  const names: Record<string, string> = {
    domain_member: 'Domain Member',
    dns_client: 'DNS',
    network_member: 'Subnet',
    dhcp_client: 'DHCP',
    vpn_client: 'VPN',
    wan_uplink: 'Public WAN',
    rdp_session: 'RDP Session',
    ual_access: 'UAL Access',
    runs_service: 'Service',
    has_application: 'App',
  };
  return names[edgeType] || edgeType;
}

export function getNodeLabel(data: NetworkNodeData, maxLength: number = 22): string {
  const label = data.hostname || 'Unknown';
  return label.length > maxLength ? `${label.substring(0, maxLength)}...` : label;
}

export function getPrimaryIp(data: NetworkNodeData): string | null {
  const ips =
    (data.all_ip_addresses && data.all_ip_addresses.length > 0
      ? data.all_ip_addresses
      : data.ip_addresses) || [];
  // Prefer private RFC1918 LAN IP first for host location clarity; public IPs show as WAN badge
  const privateIp = ips.find(
    (ip) =>
      ip &&
      !ip.startsWith('127.') &&
      ip !== '::1' &&
      (ip.startsWith('10.') ||
        ip.startsWith('192.168.') ||
        /^172\.(1[6-9]|2\d|3[01])\./.test(ip))
  );
  if (privateIp) return privateIp;
  const valid = ips.filter((ip) => ip && !ip.startsWith('127.') && ip !== '::1');
  if (valid.length > 0) return valid[0];
  return ips[0] || null;
}

export function getShortOsLabel(os?: string): string {
  if (!os) return '';
  return os
    .replace('Microsoft ', '')
    .replace('Enterprise', 'Ent')
    .replace('Professional', 'Pro')
    .replace('Standard', 'Std')
    .trim();
}

export function getConfidenceColor(confidence: string): string {
  const confidenceColors: Record<string, string> = {
    high: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    low: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  };

  return confidenceColors[confidence] || 'bg-slate-500/15 text-slate-300 border-slate-500/40';
}

export function getTypeBadgeClasses(nodeType: string): string {
  const classes: Record<string, string> = {
    domain_controller: 'bg-purple-500/15 text-purple-200 border-purple-500/40',
    server: 'bg-orange-500/15 text-orange-200 border-orange-500/40',
    workstation: 'bg-blue-500/15 text-blue-200 border-blue-500/40',
    dns_server: 'bg-sky-500/15 text-sky-200 border-sky-500/40',
    dhcp_server: 'bg-emerald-500/15 text-emerald-200 border-emerald-500/40',
    network: 'bg-cyan-500/15 text-cyan-200 border-cyan-500/40',
    vpn_network: 'bg-amber-500/15 text-amber-200 border-amber-500/40',
    internet: 'bg-sky-500/20 text-sky-200 border-sky-400/50',
    service: 'bg-indigo-500/15 text-indigo-200 border-indigo-500/40',
    application: 'bg-pink-500/15 text-pink-200 border-pink-500/40',
  };
  return classes[nodeType] || 'bg-slate-500/20 text-slate-200 border-slate-500/40';
}

export function getCategoryDisplayName(category?: string | number): string {
  if (typeof category === 'number') {
    return category === 0 ? 'Public' : category === 1 ? 'Private' : category === 2 ? 'Domain' : 'Unknown';
  }
  const map: Record<string, string> = {
    rmm_remote: 'RMM / Remote Access',
    security_edr: 'Security / EDR',
    database: 'Database',
    web_server: 'Web Server',
    identity_directory: 'Identity / AD',
    admin_tool: 'Admin / CLI Tool',
    browser: 'Browser',
    application: 'Application',
  };
  return (category && map[category]) || 'Application';
}

export function formatIpAddresses(ipAddresses: string[]): string {
  if (!ipAddresses || ipAddresses.length === 0) return 'None';
  const cleaned = ipAddresses.filter(Boolean);
  if (cleaned.length === 0) return 'None';
  return cleaned.join(', ');
}

export function formatForensicTimestamp(value?: string | null): string {
  if (!value) return 'Unknown';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime()) || parsed.getFullYear() < 1980) {
    return 'Unknown';
  }
  return parsed.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function getNodeTypeDisplayName(nodeType: string): string {
  const typeNames: Record<string, string> = {
    workstation: 'Workstation',
    server: 'Server',
    domain_controller: 'Domain Controller',
    dns_server: 'DNS Server',
    dhcp_server: 'DHCP Server',
    network: 'Subnet / Network',
    vpn_network: 'VPN Network',
    internet: 'Internet / WAN',
    infrastructure: 'Infrastructure',
    service: 'Service',
    application: 'Application',
  };

  return typeNames[nodeType] || 'Endpoint';
}
