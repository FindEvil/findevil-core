'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import ReactFlow, {
  Background,
  Controls,
  Edge,
  Handle,
  MarkerType,
  MiniMap,
  Node,
  NodeTypes,
  Position,
  ReactFlowInstance,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
} from 'reactflow';
import 'reactflow/dist/style.css';

import {
  AlertTriangle,
  Building2,
  Download,
  Filter,
  GitFork,
  Globe,
  HelpCircle,
  Layers,
  LayoutGrid,
  Map as MapIcon,
  Network,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { NetworkDiagramData, NetworkEdge, NetworkNode, NetworkNodeData } from '@/types/Case';
import { ConnectedNeighbor, NetworkEntityCard } from './NetworkEntityCard';
import {
  LayoutMode,
  NODE_HEIGHT,
  NODE_WIDTH,
  getCategoryDisplayName,
  getEdgeStyle,
  getEdgeTypeDisplayName,
  getNodeAccentClass,
  getNodeBackgroundColor,
  getNodeColor,
  getNodeIcon,
  getNodeLabel,
  getPrimaryIp,
  layoutNodes,
} from '@/lib/network-diagram-utils';
import { apiFetch } from '@/lib/api-client';

interface NetworkDiagramProps {
  caseId?: number;
  systemId?: number;
}

interface CustomNodeRenderData extends NetworkNodeData {
  __selected?: boolean;
  __dimmed?: boolean;
  __showRisk?: boolean;
}

const handleClass =
  '!w-2 !h-2 !bg-primary/70 !border !border-background opacity-0 group-hover:opacity-100 transition-opacity';

const EntityDiagramCard = ({
  data,
  forcedType,
}: {
  data: CustomNodeRenderData;
  forcedType?: string;
}) => {
  const nodeType = forcedType || data.entity_type || data.node_type || 'infrastructure';
  const Icon = getNodeIcon(nodeType);
  const color = getNodeColor(nodeType, data.is_evidence);
  const bgColor = getNodeBackgroundColor(nodeType, data.is_evidence);
  const accentClass = getNodeAccentClass(nodeType);
  const primaryIp = getPrimaryIp(data);
  const alertCount = (data.risk?.detection_count || 0) + (data.risk?.lead_count || 0);
  const showRisk = Boolean(data.__showRisk && alertCount > 0);
  const hasPublicIp = (data.public_ips?.length || 0) > 0 || Boolean(data.is_external);
  const extraIpCount = Math.max(0, (data.all_ip_addresses?.length || data.ip_addresses?.length || 0) - 1);

  let subtitle = primaryIp || '';
  if (!subtitle && nodeType === 'network' && data.subnet_info?.cidr) {
    subtitle = data.subnet_info.cidr;
  } else if (!subtitle && nodeType === 'service' && data.port) {
    subtitle = `${data.protocol ? `${data.protocol}/` : ''}${data.port}`;
  } else if (!subtitle && nodeType === 'application') {
    subtitle = data.vendor || getCategoryDisplayName(data.category);
  } else if (!subtitle && nodeType === 'internet') {
    subtitle = `${data.discovery_count || 0} external link${data.discovery_count === 1 ? '' : 's'}`;
  } else if (!subtitle && data.domain) {
    subtitle = data.domain;
  }

  let rightHint: string | null = null;
  if (data.is_evidence && (data.service_count || 0) > 0) {
    rightHint = `${data.service_count} svc`;
  } else if (!data.is_evidence && nodeType !== 'internet' && data.discovery_count) {
    rightHint = `${data.discovery_count} host${data.discovery_count === 1 ? '' : 's'}`;
  } else if (extraIpCount > 0) {
    rightHint = `+${extraIpCount} IP`;
  }

  return (
    <div
      style={{ width: NODE_WIDTH, height: NODE_HEIGHT }}
      title={`${data.hostname}${subtitle ? ` · ${subtitle}` : ''}`}
      className={`group relative rounded-lg border border-l-[3px] px-3 py-2.5 flex flex-col justify-between transition-all shadow-sm hover:shadow-md ${bgColor} ${
        showRisk ? 'border-l-rose-500' : accentClass
      } ${
        data.__selected
          ? 'ring-2 ring-primary border-primary shadow-md shadow-primary/20'
          : showRisk
            ? 'border-rose-500/60'
            : ''
      } ${data.__dimmed ? 'opacity-20' : 'opacity-100'}`}
    >
      <Handle type="target" position={Position.Top} className={handleClass} />
      <Handle type="source" position={Position.Bottom} className={handleClass} />

      {/* Top Line: Icon + Hostname + Compact Badges */}
      <div className="flex items-center justify-between gap-1.5 min-w-0">
        <div className="flex items-center gap-2 min-w-0">
          <Icon className={`h-4 w-4 shrink-0 ${color}`} />
          <span className="text-[13px] font-semibold text-foreground truncate">
            {getNodeLabel(data, 22)}
          </span>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {(data.acquisition_count || 0) > 1 && (
            <span
              className="px-1 py-0.5 rounded bg-muted border border-border text-[10px] font-medium text-muted-foreground leading-none"
              title={`${data.acquisition_count} merged acquisitions`}
            >
              ×{data.acquisition_count}
            </span>
          )}
          {hasPublicIp && nodeType !== 'internet' && (
            <span
              className="inline-flex items-center justify-center p-0.5 rounded bg-sky-500/20 border border-sky-500/40 text-sky-300"
              title={
                data.is_external
                  ? 'External / Internet resolver'
                  : `Public IP: ${(data.public_ips || []).join(', ')}`
              }
            >
              <Globe className="h-2.5 w-2.5" />
            </span>
          )}
          {showRisk && (
            <span
              className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-rose-500/20 border border-rose-500/50 text-[10px] font-semibold text-rose-200 leading-none"
              title={`${alertCount} detection/lead alert(s)`}
            >
              <AlertTriangle className="h-2.5 w-2.5 text-rose-400" />
              {alertCount}
            </span>
          )}
        </div>
      </div>

      {/* Bottom Line: Monospace IP / CIDR + Right Hint */}
      <div className="flex items-center justify-between gap-2 pt-1">
        <span className="text-[11px] font-mono text-muted-foreground truncate">
          {subtitle || 'No IP observed'}
        </span>
        {rightHint && (
          <span className="text-[10px] text-muted-foreground/80 shrink-0 font-mono">
            {rightHint}
          </span>
        )}
      </div>
    </div>
  );
};

const WorkstationNode = ({ data }: { data: CustomNodeRenderData }) => (
  <EntityDiagramCard data={data} forcedType="workstation" />
);

const ServerNode = ({ data }: { data: CustomNodeRenderData }) => (
  <EntityDiagramCard data={data} forcedType="server" />
);

const DomainControllerNode = ({ data }: { data: CustomNodeRenderData }) => (
  <EntityDiagramCard data={data} forcedType="domain_controller" />
);

const InfrastructureNode = ({ data }: { data: CustomNodeRenderData }) => (
  <EntityDiagramCard data={data} />
);

const GroupNode = ({
  data,
  style,
}: {
  data: {
    label?: string;
    subtitle?: string;
    count?: number;
    width?: number;
    height?: number;
    is_subnet_zone?: boolean;
    __selected?: boolean;
  };
  style?: { width?: number; height?: number };
}) => {
  const label = data?.label || 'Group';
  const w = style?.width ?? data?.width ?? 300;
  const h = style?.height ?? data?.height ?? 200;
  const isSubnet = Boolean(data?.is_subnet_zone);
  return (
    <div
      className={`rounded-xl border backdrop-blur-[1px] overflow-hidden transition-colors ${
        data?.__selected
          ? 'border-cyan-400 ring-2 ring-cyan-400/30 bg-cyan-950/15'
          : isSubnet
            ? 'border-cyan-500/35 bg-cyan-950/10'
            : 'border-primary/35 bg-card/30'
      }`}
      style={{ width: w, height: h }}
    >
      <div
        className={`px-3.5 py-2 border-b flex items-center justify-between gap-2 ${
          isSubnet
            ? 'bg-cyan-500/10 border-cyan-500/25 cursor-pointer hover:bg-cyan-500/15'
            : 'bg-primary/15 border-primary/25'
        }`}
      >
        <div className="min-w-0">
          <div
            className={`text-xs font-semibold tracking-wide truncate ${
              isSubnet ? 'text-cyan-300' : 'text-primary uppercase'
            }`}
          >
            {label}
          </div>
          {data?.subtitle && (
            <div className="text-[10px] font-mono text-muted-foreground truncate">
              {data.subtitle}
            </div>
          )}
        </div>
        {typeof data?.count === 'number' && (
          <span className="text-[11px] font-mono text-muted-foreground shrink-0">{data.count}</span>
        )}
      </div>
    </div>
  );
};

const nodeTypes: NodeTypes = {
  group: GroupNode,
  workstation: WorkstationNode,
  server: ServerNode,
  domain_controller: DomainControllerNode,
  dns_server: InfrastructureNode,
  dhcp_server: InfrastructureNode,
  network: InfrastructureNode,
  vpn_network: InfrastructureNode,
  internet: InfrastructureNode,
  infrastructure: InfrastructureNode,
  service: InfrastructureNode,
  application: InfrastructureNode,
};

const ALL_LEGEND_TYPES = [
  { key: 'internet', label: 'Internet / WAN' },
  { key: 'domain_controller', label: 'Domain Controller' },
  { key: 'server', label: 'Server' },
  { key: 'workstation', label: 'Workstation' },
  { key: 'network', label: 'Subnet' },
  { key: 'dns_server', label: 'DNS' },
  { key: 'dhcp_server', label: 'DHCP' },
  { key: 'vpn_network', label: 'VPN' },
  { key: 'service', label: 'Service' },
  { key: 'application', label: 'Application' },
] as const;

const EDGE_LEGEND_TYPES = [
  'domain_member',
  'wan_uplink',
  'vpn_client',
  'dns_client',
  'dhcp_client',
  'network_member',
  'rdp_session',
  'ual_access',
  'runs_service',
  'has_application',
] as const;

export const NetworkDiagram: React.FC<NetworkDiagramProps> = ({ caseId, systemId }) => {
  const [rawNodes, setRawNodes] = useState<NetworkNode[]>([]);
  const [rawEdges, setRawEdges] = useState<NetworkEdge[]>([]);
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [metadata, setMetadata] = useState<NetworkDiagramData['metadata'] | null>(null);

  // Workspace view & layer state ('architecture' = subnets as real zone containers + WAN perimeter)
  const [layoutMode, setLayoutMode] = useState<LayoutMode>('architecture');
  const [deduplicate, setDeduplicate] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [onlyAtRisk, setOnlyAtRisk] = useState(false);
  const [showInfra, setShowInfra] = useState(true);
  const [showHosts, setShowHosts] = useState(true);
  const [showServices, setShowServices] = useState(false);
  const [showApps, setShowApps] = useState(false);
  const [showRiskOverlay, setShowRiskOverlay] = useState(true);
  const [showMiniMap, setShowMiniMap] = useState(false);
  const [focusIsolated, setFocusIsolated] = useState(false);
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set());
  const [hiddenEdgeTypes, setHiddenEdgeTypes] = useState<Set<string>>(new Set());

  const rfInstanceRef = useRef<ReactFlowInstance | null>(null);
  const canvasWrapperRef = useRef<HTMLDivElement | null>(null);

  const fetchNetworkData = useCallback(async () => {
    try {
      setIsLoading(true);
      setError(null);

      let url: string;
      if (caseId) {
        url = `/api/organizations/${caseId}/network-diagram/?dedup=${deduplicate ? 'true' : 'false'}`;
      } else if (systemId) {
        url = `/api/systems/${systemId}/network-diagram/`;
      } else {
        throw new Error('Either caseId or systemId must be provided');
      }

      const response = await apiFetch(url);
      if (!response.ok) {
        throw new Error(`Failed to fetch network data: ${response.statusText}`);
      }

      const data: NetworkDiagramData = await response.json();
      setRawNodes(data.nodes || []);
      setRawEdges(data.edges || []);
      setMetadata(data.metadata);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load network data');
    } finally {
      setIsLoading(false);
    }
  }, [caseId, systemId, deduplicate]);

  const handleRefresh = useCallback(async () => {
    if (!caseId) {
      await fetchNetworkData();
      return;
    }
    try {
      setIsRefreshing(true);
      const response = await apiFetch(`/api/organizations/${caseId}/network-entities/refresh/`, {
        method: 'POST',
      });
      if (response.ok) {
        await fetchNetworkData();
      }
    } catch (err) {
      console.error('Failed to refresh network entities:', err);
    } finally {
      setIsRefreshing(false);
    }
  }, [caseId, fetchNetworkData]);

  useEffect(() => {
    fetchNetworkData();
  }, [fetchNetworkData]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSelectedNodeId(null);
        setFocusIsolated(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const typeCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const node of rawNodes) {
      if (node.type === 'group') continue;
      counts[node.type] = (counts[node.type] || 0) + 1;
    }
    return counts;
  }, [rawNodes]);

  // Filter visible nodes & edges
  const { visibleRawNodes, visibleRawEdges, availableEdgeTypes } = useMemo(() => {
    const infraTypes = new Set([
      'dns_server',
      'dhcp_server',
      'network',
      'vpn_network',
      'internet',
      'infrastructure',
    ]);
    const hostTypes = new Set(['workstation', 'server', 'domain_controller']);

    const filteredNodes = rawNodes.filter((n) => {
      if (n.type === 'group') return false;
      if (hiddenTypes.has(n.type)) return false;
      if (infraTypes.has(n.type) && !showInfra) return false;
      if (hostTypes.has(n.type) && !showHosts) return false;
      if (n.type === 'service' && !showServices) return false;
      if (n.type === 'application' && !showApps) return false;
      return true;
    });

    const visibleIds = new Set(filteredNodes.map((n) => n.id));
    const candidateEdges = rawEdges.filter((e) => {
      if (!visibleIds.has(e.source) || !visibleIds.has(e.target)) return false;
      // In Architecture mode, hosts already sit directly inside their Subnet container,
      // so omit redundant intra-zone network_member lines to keep cross-tier links crisp.
      if (layoutMode === 'architecture' && e.type === 'network_member') return false;
      return true;
    });
    const edgeTypeSet = new Set(candidateEdges.map((e) => e.type));
    const filteredEdges = candidateEdges.filter((e) => !hiddenEdgeTypes.has(e.type));

    return {
      visibleRawNodes: filteredNodes,
      visibleRawEdges: filteredEdges,
      availableEdgeTypes: edgeTypeSet,
    };
  }, [
    rawNodes,
    rawEdges,
    showInfra,
    showHosts,
    showServices,
    showApps,
    hiddenTypes,
    hiddenEdgeTypes,
    layoutMode,
  ]);

  // Include all rawEdges in inspector Links even when architecture mode hides intra-zone Subnet lines
  const selectedNeighbors: ConnectedNeighbor[] = useMemo(() => {
    if (!selectedNodeId) return [];
    const nodeMap = new Map(rawNodes.map((n) => [n.id, n]));
    const list: ConnectedNeighbor[] = [];
    for (const edge of rawEdges) {
      if (edge.source === selectedNodeId) {
        const targetNode = nodeMap.get(edge.target);
        if (targetNode) {
          list.push({ edge, direction: 'outgoing', node: targetNode });
        }
      } else if (edge.target === selectedNodeId) {
        const sourceNode = nodeMap.get(edge.source);
        if (sourceNode) {
          list.push({ edge, direction: 'incoming', node: sourceNode });
        }
      }
    }
    return list;
  }, [selectedNodeId, rawNodes, rawEdges]);

  // Layout & decorate React Flow nodes and edges
  useEffect(() => {
    // Pass rawEdges for subnet membership resolution even if network_member edges are visually hidden
    const layoutInputEdges =
      layoutMode === 'architecture'
        ? rawEdges.filter(
            (e) =>
              visibleRawNodes.some((n) => n.id === e.source) &&
              visibleRawNodes.some((n) => n.id === e.target)
          )
        : visibleRawEdges;

    const layouted = layoutNodes(visibleRawNodes, layoutInputEdges, layoutMode);

    const q = searchQuery.trim().toLowerCase();
    const isolatedSet = new Set<string>();
    if (focusIsolated && selectedNodeId) {
      isolatedSet.add(selectedNodeId);
      for (const n of selectedNeighbors) {
        isolatedSet.add(n.node.id);
      }
    }

    const matchesSearch = (d: NetworkNodeData): boolean => {
      if (!q) return true;
      if ((d.hostname || '').toLowerCase().includes(q)) return true;
      if ((d.domain || '').toLowerCase().includes(q)) return true;
      if ((d.os_display_name || '').toLowerCase().includes(q)) return true;
      if ((d.all_ip_addresses || d.ip_addresses || []).some((ip) => ip.toLowerCase().includes(q))) {
        return true;
      }
      if ((d.services || []).some((s) => s.name.toLowerCase().includes(q) || (s.port || '').includes(q))) {
        return true;
      }
      if ((d.applications || []).some((a) => a.name.toLowerCase().includes(q))) {
        return true;
      }
      return false;
    };

    const rfNodes: Node[] = layouted.map((node) => {
      const isGroup = node.type === 'group';
      const isSubnetGroup = isGroup && Boolean((node.data as { is_subnet_zone?: boolean })?.is_subnet_zone);
      const isSelected = node.id === selectedNodeId;
      let dimmed = false;
      if (!isGroup) {
        if (q && !matchesSearch(node.data)) dimmed = true;
        if (onlyAtRisk && ((node.data?.risk?.detection_count || 0) + (node.data?.risk?.lead_count || 0)) === 0) {
          dimmed = true;
        }
        if (focusIsolated && selectedNodeId && !isolatedSet.has(node.id)) dimmed = true;
      }

      const base: Node = {
        id: node.id,
        type: node.type,
        position: node.position,
        data: {
          ...node.data,
          __selected: isSelected,
          __dimmed: dimmed,
          __showRisk: showRiskOverlay,
        },
        draggable: !isGroup,
        selectable: !isGroup || isSubnetGroup,
      };
      if (node.parentId) {
        base.parentId = node.parentId;
        base.extent = node.extent ?? 'parent';
      }
      if (node.className) base.className = node.className;
      if (node.style) base.style = node.style;
      return base;
    });

    const rfEdges: Edge[] = visibleRawEdges.map((edge) => {
      const baseStyle = getEdgeStyle(edge.type);
      const touchesSelected =
        selectedNodeId && (edge.source === selectedNodeId || edge.target === selectedNodeId);
      const dimmed =
        (focusIsolated && selectedNodeId && !touchesSelected) ||
        (selectedNodeId && !focusIsolated && !touchesSelected);

      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        type: 'smoothstep',
        animated: edge.type === 'rdp_session' || edge.type === 'ual_access',
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 13,
          height: 13,
          color: baseStyle.stroke,
        },
        style: {
          ...baseStyle,
          strokeWidth: touchesSelected ? baseStyle.strokeWidth + 1 : baseStyle.strokeWidth,
          opacity: dimmed ? 0.14 : touchesSelected ? 1 : 0.68,
        },
        label: touchesSelected && (focusIsolated || selectedNeighbors.length <= 4) ? edge.label : undefined,
        labelStyle: { fill: '#e2e8f0', fontSize: 10, fontWeight: 500 },
        labelBgStyle: { fill: '#0f172a', fillOpacity: 0.88 },
        labelBgPadding: [4, 2] as [number, number],
        labelBgBorderRadius: 4,
      };
    });

    setNodes(rfNodes);
    setEdges(rfEdges);
  }, [
    visibleRawNodes,
    visibleRawEdges,
    rawEdges,
    layoutMode,
    searchQuery,
    onlyAtRisk,
    selectedNodeId,
    selectedNeighbors,
    focusIsolated,
    showRiskOverlay,
    setNodes,
    setEdges,
  ]);

  const inspectorOpen = Boolean(selectedNodeId);

  useEffect(() => {
    if (!rfInstanceRef.current || nodes.length === 0) return;
    const timer = setTimeout(() => {
      rfInstanceRef.current?.fitView({ padding: 0.16, duration: 220 });
    }, 60);
    return () => clearTimeout(timer);
  }, [
    layoutMode,
    showInfra,
    showHosts,
    showServices,
    showApps,
    deduplicate,
    inspectorOpen,
    nodes.length,
  ]);

  const selectedNode = useMemo(
    () => rawNodes.find((n) => n.id === selectedNodeId) || null,
    [rawNodes, selectedNodeId]
  );

  useEffect(() => {
    if (!selectedNodeId) return;
    const existsInVisible = visibleRawNodes.some((n) => n.id === selectedNodeId);
    const existsAsSubnetGroup =
      layoutMode === 'architecture' &&
      rawNodes.some((n) => n.id === selectedNodeId && n.type === 'network');
    if (!existsInVisible && !existsAsSubnetGroup) {
      setSelectedNodeId(null);
      setFocusIsolated(false);
    }
  }, [selectedNodeId, visibleRawNodes, rawNodes, layoutMode]);

  const onNodeClick = useCallback((_: React.MouseEvent, node: Node) => {
    if (node.type === 'group') {
      if ((node.data as { is_subnet_zone?: boolean })?.is_subnet_zone) {
        setSelectedNodeId(node.id);
      }
      return;
    }
    setSelectedNodeId(node.id);
  }, []);

  const onPaneClick = useCallback(() => {
    setSelectedNodeId(null);
    setFocusIsolated(false);
  }, []);

  const handleSelectFromInspector = useCallback(
    (nodeId: string) => {
      setSelectedNodeId(nodeId);
      const target = nodes.find((n) => n.id === nodeId);
      if (target && rfInstanceRef.current) {
        rfInstanceRef.current.setCenter(
          target.position.x + NODE_WIDTH / 2,
          target.position.y + NODE_HEIGHT / 2,
          { zoom: 1, duration: 300 }
        );
      }
    },
    [nodes]
  );

  const toggleLegendType = (typeKey: string) => {
    setHiddenTypes((prev) => {
      const next = new Set(prev);
      if (next.has(typeKey)) next.delete(typeKey);
      else next.add(typeKey);
      return next;
    });
  };

  const toggleEdgeType = (edgeType: string) => {
    setHiddenEdgeTypes((prev) => {
      const next = new Set(prev);
      if (next.has(edgeType)) next.delete(edgeType);
      else next.add(edgeType);
      return next;
    });
  };

  const handleExportJson = () => {
    const payload = {
      metadata,
      nodes: visibleRawNodes,
      edges: visibleRawEdges,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `network-topology-${metadata?.organization_name || caseId || systemId || 'export'}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportSvg = () => {
    const posNodes = nodes.filter((n) => n.type !== 'group');
    if (posNodes.length === 0) return;
    const minX = Math.min(...posNodes.map((n) => n.position.x)) - 40;
    const minY = Math.min(...posNodes.map((n) => n.position.y)) - 40;
    const maxX = Math.max(...posNodes.map((n) => n.position.x + NODE_WIDTH)) + 40;
    const maxY = Math.max(...posNodes.map((n) => n.position.y + NODE_HEIGHT)) + 40;
    const width = Math.max(400, maxX - minX);
    const height = Math.max(300, maxY - minY);

    const posMap = new Map(posNodes.map((n) => [n.id, n.position]));
    const esc = (s: string) =>
      String(s || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');

    const edgeLines = visibleRawEdges
      .map((e) => {
        const s = posMap.get(e.source);
        const t = posMap.get(e.target);
        if (!s || !t) return '';
        const st = getEdgeStyle(e.type);
        const x1 = s.x + NODE_WIDTH / 2 - minX;
        const y1 = s.y + NODE_HEIGHT - minY;
        const x2 = t.x + NODE_WIDTH / 2 - minX;
        const y2 = t.y - minY;
        return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${st.stroke}" stroke-width="${st.strokeWidth}" ${st.strokeDasharray ? `stroke-dasharray="${st.strokeDasharray}"` : ''} opacity="0.75" />`;
      })
      .join('\n');

    const nodeBoxes = posNodes
      .map((n) => {
        const x = n.position.x - minX;
        const y = n.position.y - minY;
        const d = n.data as NetworkNodeData;
        const ip = getPrimaryIp(d) || d.subnet_info?.cidr || '';
        return `<g transform="translate(${x},${y})">
          <rect width="${NODE_WIDTH}" height="${NODE_HEIGHT}" rx="8" fill="#111827" stroke="#334155" stroke-width="1.5" />
          <text x="12" y="28" fill="#f8fafc" font-family="sans-serif" font-size="13" font-weight="600">${esc(getNodeLabel(d, 20))}</text>
          <text x="12" y="54" fill="#94a3b8" font-family="monospace" font-size="11">${esc(ip)}</text>
        </g>`;
      })
      .join('\n');

    const svgDoc = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
      <rect width="100%" height="100%" fill="#0b0f19" />
      ${edgeLines}
      ${nodeBoxes}
    </svg>`;
    const blob = new Blob([svgDoc], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `network-map-${metadata?.organization_name || caseId || systemId || 'export'}.svg`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (isLoading) {
    return (
      <Card className="border border-border rounded-xl h-[calc(100vh-110px)] min-h-[600px] flex items-center justify-center bg-card/40">
        <CardContent className="flex items-center justify-center flex-1 p-0">
          <div className="text-center space-y-3">
            <RefreshCw className="h-8 w-8 text-primary mx-auto animate-spin" />
            <div className="text-base font-medium text-foreground">
              Mapping Network Architecture...
            </div>
            <p className="text-xs text-muted-foreground">
              Correlating subnets, endpoints, services, applications, and WAN links
            </p>
          </div>
        </CardContent>
      </Card>
    );
  }

  if (error) {
    return (
      <Card className="border-2 border-dashed border-border rounded-xl h-[calc(100vh-110px)] min-h-[560px] flex items-center justify-center bg-card/40">
        <CardContent className="flex items-center justify-center flex-1 p-0">
          <div className="text-center space-y-3">
            <div className="text-lg font-medium text-destructive">Error Loading Network Map</div>
            <div className="text-sm text-muted-foreground">{error}</div>
            <Button variant="outline" size="sm" onClick={fetchNetworkData}>
              <RefreshCw className="h-4 w-4 mr-2" />
              Retry
            </Button>
          </div>
        </CardContent>
      </Card>
    );
  }

  if (rawNodes.length === 0) {
    return (
      <Card className="border-2 border-dashed border-border rounded-xl h-[calc(100vh-110px)] min-h-[560px] flex items-center justify-center bg-card/40">
        <CardContent className="flex items-center justify-center flex-1 p-0">
          <div className="text-center space-y-3">
            <Network className="h-14 w-14 text-muted-foreground mx-auto" />
            <div>
              <h3 className="text-lg font-medium text-foreground mb-1">No Network Data</h3>
              <p className="text-sm text-muted-foreground max-w-md">
                {metadata?.message ||
                  'No network entities discovered yet. Ingest system artifacts or click Auto-Generate.'}
              </p>
            </div>
            <Button variant="outline" size="sm" onClick={handleRefresh} disabled={isRefreshing}>
              <RefreshCw className={`h-4 w-4 mr-2 ${isRefreshing ? 'animate-spin' : ''}`} />
              Auto-Generate
            </Button>
          </div>
        </CardContent>
      </Card>
    );
  }

  const serviceCount = typeCounts.service || 0;
  const appCount = typeCounts.application || 0;
  const subnetCount = typeCounts.network || 0;
  const hostCount = (typeCounts.workstation || 0) + (typeCounts.server || 0) + (typeCounts.domain_controller || 0);
  const atRiskHostCount = rawNodes.filter(
    (n) => (n.data?.risk?.detection_count || 0) + (n.data?.risk?.lead_count || 0) > 0
  ).length;
  const activeFilterCount = hiddenTypes.size + hiddenEdgeTypes.size + (onlyAtRisk ? 1 : 0);

  return (
    <div className="space-y-1.5">
      {/* Canvas-First Full-Height Workspace with Floating HUD Overlays */}
      <div
        ref={canvasWrapperRef}
        className="network-diagram-flow bg-background border border-border rounded-xl h-[calc(100vh-112px)] min-h-[620px] flex flex-col lg:flex-row overflow-hidden relative"
      >
        <div className="relative flex-1 min-w-0 min-h-[460px]">
          <ReactFlowProvider>
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={onNodeClick}
              onPaneClick={onPaneClick}
              onInit={(instance) => {
                rfInstanceRef.current = instance;
                instance.fitView({ padding: 0.12 });
              }}
              nodeTypes={nodeTypes}
              fitView
              minZoom={0.2}
              maxZoom={2}
              className="bg-background"
            >
              <Background color="hsl(var(--border))" gap={24} size={1} />
              <Controls position="bottom-left" />
              {showMiniMap && (
                <MiniMap
                  position="bottom-right"
                  style={{ width: 156, height: 104 }}
                  nodeColor={(node) => {
                    const data = node.data as NetworkNodeData;
                    return data?.is_evidence ? '#6366f1' : '#22d3ee';
                  }}
                />
              )}
            </ReactFlow>
          </ReactFlowProvider>

          {/* Floating Top-Left & Top-Right HUD: Single-Row Non-Wrapping Layout */}
          <div className="absolute top-3 left-3 right-3 z-20 flex items-center justify-between gap-2 pointer-events-none">
            <div className="flex items-center gap-1.5 rounded-lg border border-border/90 bg-card/90 backdrop-blur-md p-1 shadow-lg pointer-events-auto min-w-0 overflow-x-auto">
              <div className="relative w-36 sm:w-44 shrink-0">
                <Search className="h-3.5 w-3.5 absolute left-2.5 top-2 text-muted-foreground" />
                <Input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search host, IP..."
                  className="h-7 pl-8 pr-6 text-xs bg-background/80 border-border/80"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => setSearchQuery('')}
                    className="absolute right-2 top-1.5 text-muted-foreground hover:text-foreground"
                    aria-label="Clear search"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              {/* View Mode Switcher */}
              <div className="flex items-center rounded-md border border-border bg-background/60 p-0.5">
                <Button
                  variant="ghost"
                  size="sm"
                  className={`h-6 text-[11px] px-2 ${
                    layoutMode === 'architecture'
                      ? 'bg-primary/25 text-foreground border border-primary/50'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                  onClick={() => setLayoutMode('architecture')}
                  title="Hosts nested inside Subnet segments with Internet/VPN perimeter"
                >
                  <Building2 className="h-3 w-3 mr-1" />
                  Architecture
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  className={`h-6 text-[11px] px-2 ${
                    layoutMode === 'topology'
                      ? 'bg-primary/25 text-foreground border border-primary/50'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                  onClick={() => setLayoutMode('topology')}
                  title="Hierarchical tiers"
                >
                  <GitFork className="h-3 w-3 mr-1" />
                  Topology
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  className={`h-6 text-[11px] px-2 ${
                    layoutMode === 'grouped'
                      ? 'bg-primary/25 text-foreground border border-primary/50'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                  onClick={() => setLayoutMode('grouped')}
                  title="Grouped by asset role"
                >
                  <LayoutGrid className="h-3 w-3 mr-1" />
                  By Role
                </Button>
              </div>

              {/* Layers Popover */}
              <Popover>
                <PopoverTrigger asChild>
                  <Button
                    variant="outline"
                    size="sm"
                    className={`h-7 text-xs px-2.5 bg-background/60 ${
                      showServices || showApps
                        ? 'border-primary/60 bg-primary/15 text-foreground'
                        : ''
                    }`}
                  >
                    <Layers className="h-3.5 w-3.5 mr-1.5 text-primary" />
                    Layers
                  </Button>
                </PopoverTrigger>
                <PopoverContent align="start" className="w-64 p-3 space-y-2.5">
                  <div className="text-xs font-semibold text-foreground">Visible Map Layers</div>
                  <div className="space-y-1.5 text-xs">
                    {[
                      { label: 'Infrastructure & Subnets', active: showInfra, toggle: () => setShowInfra((v) => !v) },
                      { label: 'Workstations & Servers', active: showHosts, toggle: () => setShowHosts((v) => !v) },
                      { label: `Exposed Services (${serviceCount})`, active: showServices, toggle: () => setShowServices((v) => !v) },
                      { label: `Notable Applications (${appCount})`, active: showApps, toggle: () => setShowApps((v) => !v) },
                      { label: 'Detection & Lead Risk Badges', active: showRiskOverlay, toggle: () => setShowRiskOverlay((v) => !v) },
                    ].map((item) => (
                      <button
                        key={item.label}
                        type="button"
                        onClick={item.toggle}
                        className="w-full flex items-center justify-between rounded px-2 py-1.5 hover:bg-muted/60 text-left"
                      >
                        <span className={item.active ? 'text-foreground' : 'text-muted-foreground'}>
                          {item.label}
                        </span>
                        <span
                          className={`w-2 h-2 rounded-full ${
                            item.active ? 'bg-primary' : 'bg-muted-foreground/30'
                          }`}
                        />
                      </button>
                    ))}
                    {caseId && (
                      <div className="pt-1.5 border-t border-border">
                        <button
                          type="button"
                          onClick={() => setDeduplicate((d) => !d)}
                          className="w-full flex items-center justify-between rounded px-2 py-1.5 hover:bg-muted/60 text-left"
                        >
                          <span className="text-foreground">Merge Duplicate Acquisitions</span>
                          <span
                            className={`w-2 h-2 rounded-full ${
                              deduplicate ? 'bg-emerald-400' : 'bg-muted-foreground/30'
                            }`}
                          />
                        </button>
                      </div>
                    )}
                  </div>
                </PopoverContent>
              </Popover>

              {/* Filters Popover */}
              <Popover>
                <PopoverTrigger asChild>
                  <Button
                    variant="outline"
                    size="sm"
                    className={`h-7 text-xs px-2.5 bg-background/60 ${
                      activeFilterCount > 0 ? 'border-primary/60 bg-primary/15 text-foreground' : ''
                    }`}
                  >
                    <Filter className="h-3.5 w-3.5 mr-1.5" />
                    Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ''}
                  </Button>
                </PopoverTrigger>
                <PopoverContent align="start" className="w-72 p-3 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-foreground">Asset &amp; Link Filters</span>
                    {activeFilterCount > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setHiddenTypes(new Set());
                          setHiddenEdgeTypes(new Set());
                          setOnlyAtRisk(false);
                        }}
                        className="text-[11px] text-primary hover:underline"
                      >
                        Reset all
                      </button>
                    )}
                  </div>
                  <div className="space-y-1.5">
                    <div className="text-[10px] uppercase tracking-wider text-muted-foreground">
                      Node Types
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {ALL_LEGEND_TYPES.map(({ key, label }) => {
                        const count = typeCounts[key] || 0;
                        if (count === 0) return null;
                        const isHidden = hiddenTypes.has(key);
                        return (
                          <button
                            key={key}
                            type="button"
                            onClick={() => toggleLegendType(key)}
                            className={`text-[11px] px-2 py-0.5 rounded border ${
                              isHidden
                                ? 'bg-muted/20 border-border/50 text-muted-foreground/50 line-through'
                                : 'bg-muted/60 border-border text-foreground'
                            }`}
                          >
                            {label} ({count})
                          </button>
                        );
                      })}
                    </div>
                  </div>
                  {availableEdgeTypes.size > 0 && (
                    <div className="space-y-1.5 pt-1 border-t border-border">
                      <div className="text-[10px] uppercase tracking-wider text-muted-foreground">
                        Connection Types
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {EDGE_LEGEND_TYPES.filter((et) => availableEdgeTypes.has(et)).map((et) => {
                          const st = getEdgeStyle(et);
                          const isHidden = hiddenEdgeTypes.has(et);
                          return (
                            <button
                              key={et}
                              type="button"
                              onClick={() => toggleEdgeType(et)}
                              className={`inline-flex items-center gap-1.5 text-[11px] px-2 py-0.5 rounded border ${
                                isHidden
                                  ? 'bg-muted/20 border-border/50 text-muted-foreground/50 line-through'
                                  : 'bg-muted/60 border-border text-foreground'
                              }`}
                            >
                              <span
                                className="inline-block w-2.5 h-0.5"
                                style={{ backgroundColor: st.stroke }}
                              />
                              {getEdgeTypeDisplayName(et)}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </PopoverContent>
              </Popover>
            </div>

            {/* Top-Right Compact Actions (always stays on Row 1) */}
            <div className="flex items-center gap-1 rounded-lg border border-border/90 bg-card/90 backdrop-blur-md p-1 shadow-lg pointer-events-auto shrink-0">
              {atRiskHostCount > 0 && (
                <button
                  type="button"
                  onClick={() => setOnlyAtRisk((v) => !v)}
                  className={`h-7 px-2 rounded border text-[11px] font-medium transition-colors whitespace-nowrap ${
                    onlyAtRisk
                      ? 'bg-rose-500/25 border-rose-400 text-rose-100'
                      : 'bg-rose-500/10 border-rose-500/30 text-rose-300 hover:bg-rose-500/20'
                  }`}
                  title="Filter to hosts with active detections or leads"
                >
                  {atRiskHostCount} at risk
                </button>
              )}

              <Button
                variant="outline"
                size="sm"
                className={`h-7 text-xs px-2 bg-background/60 ${
                  showMiniMap ? 'border-primary/60 bg-primary/15 text-foreground' : ''
                }`}
                onClick={() => setShowMiniMap((v) => !v)}
                title="Toggle MiniMap"
              >
                <MapIcon className="h-3.5 w-3.5 mr-1" />
                Map
              </Button>

              <Popover>
                <PopoverTrigger asChild>
                  <Button variant="outline" size="sm" className="h-7 text-xs px-2 bg-background/60">
                    <Download className="h-3.5 w-3.5 mr-1" />
                    Export
                  </Button>
                </PopoverTrigger>
                <PopoverContent align="end" className="w-40 p-1.5 space-y-1">
                  <button
                    type="button"
                    onClick={handleExportSvg}
                    className="w-full text-left text-xs px-2.5 py-1.5 rounded hover:bg-muted text-foreground"
                  >
                    Export SVG Diagram
                  </button>
                  <button
                    type="button"
                    onClick={handleExportJson}
                    className="w-full text-left text-xs px-2.5 py-1.5 rounded hover:bg-muted text-foreground"
                  >
                    Export JSON Data
                  </button>
                </PopoverContent>
              </Popover>

              <Button
                variant="outline"
                size="sm"
                className="h-7 text-xs px-2.5 bg-background/60"
                onClick={handleRefresh}
                disabled={isRefreshing}
              >
                <RefreshCw className={`h-3.5 w-3.5 mr-1 ${isRefreshing ? 'animate-spin' : ''}`} />
                Refresh
              </Button>
            </div>
          </div>

          {/* Floating Bottom-Left Legend & Live Count Pill (next to zoom controls) */}
          <div className="absolute bottom-3 left-14 z-20 flex items-center gap-2 pointer-events-auto">
            <Popover>
              <PopoverTrigger asChild>
                <Button
                  variant="outline"
                  size="sm"
                  className="h-7 text-[11px] px-2.5 bg-card/90 backdrop-blur-md border-border shadow"
                >
                  <HelpCircle className="h-3 w-3 mr-1.5 text-muted-foreground" />
                  Legend
                </Button>
              </PopoverTrigger>
              <PopoverContent align="start" side="top" className="w-80 p-3 space-y-2.5">
                <div className="text-xs font-semibold text-foreground">Map Legend</div>
                <div className="grid grid-cols-2 gap-1.5 text-[11px]">
                  <div className="flex items-center gap-1.5">
                    <span className="w-1 h-3.5 rounded bg-sky-400" />
                    <span>Internet / Public WAN</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="w-1 h-3.5 rounded bg-purple-500" />
                    <span>Domain Controller</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="w-1 h-3.5 rounded bg-orange-500" />
                    <span>Server</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="w-1 h-3.5 rounded bg-blue-500" />
                    <span>Workstation</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="w-1 h-3.5 rounded bg-cyan-500" />
                    <span>Subnet Segment</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="w-1 h-3.5 rounded bg-rose-500" />
                    <span>Active Risk / Alerts</span>
                  </div>
                </div>
                {availableEdgeTypes.size > 0 && (
                  <div className="pt-2 border-t border-border flex flex-wrap gap-2 text-[11px] text-muted-foreground">
                    {EDGE_LEGEND_TYPES.filter((et) => availableEdgeTypes.has(et)).map((et) => {
                      const st = getEdgeStyle(et);
                      return (
                        <span key={et} className="inline-flex items-center gap-1">
                          <span
                            className="inline-block w-3 h-0.5"
                            style={{ backgroundColor: st.stroke }}
                          />
                          {getEdgeTypeDisplayName(et)}
                        </span>
                      );
                    })}
                  </div>
                )}
              </PopoverContent>
            </Popover>

            <div className="hidden sm:flex items-center gap-1.5 rounded-md border border-border bg-card/90 backdrop-blur-md px-2.5 py-1 text-[11px] text-muted-foreground shadow">
              <span>
                <strong className="text-foreground">{subnetCount}</strong> subnets
              </span>
              <span>·</span>
              <span>
                <strong className="text-foreground">{hostCount}</strong> hosts
              </span>
              <span>·</span>
              <span>
                <strong className="text-foreground">{visibleRawEdges.length}</strong> links
              </span>
            </div>

            {focusIsolated && selectedNode && (
              <div className="flex items-center gap-2 rounded-md border border-primary/40 bg-card/95 px-2.5 py-1 text-[11px] shadow">
                <span className="text-foreground">
                  1-Hop: <strong>{selectedNode.data.hostname}</strong>
                </span>
                <button
                  type="button"
                  onClick={() => setFocusIsolated(false)}
                  className="text-primary hover:underline font-medium"
                >
                  Show all
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Docked Right-Hand Inspector */}
        {selectedNode && (
          <NetworkEntityCard
            nodeId={selectedNode.id}
            nodeData={selectedNode.data}
            caseId={caseId}
            neighbors={selectedNeighbors}
            onSelectNode={handleSelectFromInspector}
            focusIsolated={focusIsolated}
            onToggleFocusIsolated={() => setFocusIsolated((v) => !v)}
            onClose={() => {
              setSelectedNodeId(null);
              setFocusIsolated(false);
            }}
          />
        )}
      </div>
    </div>
  );
};
