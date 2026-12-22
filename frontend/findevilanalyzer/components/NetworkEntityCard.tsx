'use client';

import React, { useMemo, useState } from 'react';
import Link from 'next/link';
import {
  AlertTriangle,
  AppWindow,
  ArrowRight,
  Check,
  Cog,
  Copy,
  ExternalLink,
  FileSearch,
  FolderLock,
  Globe,
  Network as NetworkIcon,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { NetworkEdge, NetworkNode, NetworkNodeData } from '@/types/Case';
import {
  formatBytes,
  formatForensicTimestamp,
  formatIpAddresses,
  getCategoryDisplayName,
  getConfidenceColor,
  getEdgeTypeDisplayName,
  getNodeIcon,
  getNodeTypeDisplayName,
  getTypeBadgeClasses,
} from '@/lib/network-diagram-utils';

export interface ConnectedNeighbor {
  edge: NetworkEdge;
  direction: 'outgoing' | 'incoming';
  node: NetworkNode;
}

interface NetworkEntityCardProps {
  nodeId: string;
  nodeData: NetworkNodeData;
  caseId?: number;
  neighbors?: ConnectedNeighbor[];
  onSelectNode?: (nodeId: string) => void;
  focusIsolated?: boolean;
  onToggleFocusIsolated?: () => void;
  onClose?: () => void;
}

export const NetworkEntityCard: React.FC<NetworkEntityCardProps> = ({
  nodeId,
  nodeData,
  caseId,
  neighbors = [],
  onSelectNode,
  focusIsolated = false,
  onToggleFocusIsolated,
  onClose,
}) => {
  const [filterText, setFilterText] = useState('');
  const [copiedIp, setCopiedIp] = useState(false);

  const isEvidence = nodeData.is_evidence;
  const nodeType = isEvidence
    ? nodeData.system_type || 'workstation'
    : nodeData.entity_type || nodeData.node_type || 'infrastructure';
  const Icon = getNodeIcon(nodeType);

  const services = useMemo(() => nodeData.services || [], [nodeData.services]);
  const applications = useMemo(() => nodeData.applications || [], [nodeData.applications]);
  const risk = nodeData.risk;
  const hasRisk = (risk?.detection_count || 0) > 0 || (risk?.lead_count || 0) > 0;

  const filteredServices = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return services;
    return services.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        (s.port || '').toLowerCase().includes(q) ||
        (s.app_path || '').toLowerCase().includes(q) ||
        s.source.toLowerCase().includes(q)
    );
  }, [services, filterText]);

  const filteredApps = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return applications;
    return applications.filter(
      (a) =>
        a.name.toLowerCase().includes(q) ||
        (a.vendor || '').toLowerCase().includes(q) ||
        (a.path || '').toLowerCase().includes(q) ||
        (a.category || '').toLowerCase().includes(q)
    );
  }, [applications, filterText]);

  const ipDisplay = formatIpAddresses(nodeData.all_ip_addresses || nodeData.ip_addresses);
  const primarySysId =
    nodeData.primary_system_id ||
    (nodeData.system_ids && nodeData.system_ids.length > 0 ? nodeData.system_ids[0] : undefined);

  const handleCopyIps = async () => {
    if (!ipDisplay || ipDisplay === 'None') return;
    try {
      await navigator.clipboard.writeText(ipDisplay);
      setCopiedIp(true);
      setTimeout(() => setCopiedIp(false), 1500);
    } catch {
      // Clipboard unavailable in insecure context
    }
  };

  return (
    <aside
      aria-label="Node Inspector"
      className="w-full lg:w-[390px] shrink-0 border-t lg:border-t-0 lg:border-l border-border bg-card flex flex-col h-full min-h-0"
    >
      {/* Header */}
      <div className="p-4 border-b border-border space-y-3">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="p-2 rounded-md bg-muted border border-border shrink-0 mt-0.5">
              <Icon className="h-4 w-4 text-primary" />
            </div>
            <div className="min-w-0">
              <h3
                className="text-base font-semibold text-foreground truncate"
                title={nodeData.hostname}
              >
                {nodeData.hostname}
              </h3>
              {nodeData.domain && (
                <p className="text-xs text-muted-foreground truncate">{nodeData.domain}</p>
              )}
            </div>
          </div>
          {onClose && (
            <Button
              variant="ghost"
              size="icon"
              className="h-7 w-7 shrink-0 text-muted-foreground hover:text-foreground"
              onClick={onClose}
              aria-label="Close inspector"
            >
              <X className="h-4 w-4" />
            </Button>
          )}
        </div>

        {/* High-contrast Badges */}
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant="outline" className={`${getTypeBadgeClasses(nodeType)} text-[11px]`}>
            {getNodeTypeDisplayName(nodeType)}
          </Badge>
          <Badge
            variant="outline"
            className={`${getConfidenceColor(nodeData.confidence)} text-[11px]`}
          >
            {nodeData.confidence.toUpperCase()} CONFIDENCE
          </Badge>
          {(nodeData.acquisition_count || 0) > 1 && (
            <Badge
              variant="outline"
              className="bg-muted text-foreground border-border text-[11px]"
            >
              {nodeData.acquisition_count} Acquisitions
            </Badge>
          )}
          {hasRisk && (
            <Badge
              variant="outline"
              className="bg-rose-500/15 text-rose-300 border-rose-500/40 text-[11px]"
            >
              <ShieldAlert className="h-3 w-3 mr-1" />
              {(risk?.detection_count || 0) + (risk?.lead_count || 0)} Alerts
            </Badge>
          )}
          {((nodeData.public_ips?.length || 0) > 0 || nodeData.is_external) && (
            <Badge
              variant="outline"
              className="bg-sky-500/15 text-sky-200 border-sky-500/40 text-[11px]"
            >
              <Globe className="h-3 w-3 mr-1" />
              {nodeData.is_external ? 'External' : `Public IP (${nodeData.public_ips?.length})`}
            </Badge>
          )}
        </div>

        {/* Quick Isolate & Pivot Bar */}
        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
          {onToggleFocusIsolated && (
            <Button
              variant={focusIsolated ? 'default' : 'outline'}
              size="sm"
              className="h-7 text-xs px-2.5"
              onClick={onToggleFocusIsolated}
            >
              <NetworkIcon className="h-3.5 w-3.5 mr-1.5" />
              {focusIsolated ? 'Showing 1-Hop' : 'Isolate 1-Hop'}
            </Button>
          )}
          {primarySysId && (
            <Button variant="outline" size="sm" className="h-7 text-xs px-2.5" asChild>
              <Link
                href={
                  caseId
                    ? `/organization/${caseId}/system/${primarySysId}`
                    : `/system/${primarySysId}`
                }
              >
                <ExternalLink className="h-3.5 w-3.5 mr-1.5" />
                System Detail
              </Link>
            </Button>
          )}
          {caseId && isEvidence && (
            <Button variant="outline" size="sm" className="h-7 text-xs px-2.5" asChild>
              <Link
                href={`/organization/${caseId}/search?q=${encodeURIComponent(nodeData.hostname)}`}
              >
                <FileSearch className="h-3.5 w-3.5 mr-1.5" />
                Search
              </Link>
            </Button>
          )}
        </div>
      </div>

      {/* Tabs */}
      <Tabs defaultValue="overview" className="flex-1 flex flex-col min-h-0">
        <div className="px-4 pt-2.5 border-b border-border bg-muted/20">
          <TabsList className="grid w-full grid-cols-4 h-8 bg-muted/60">
            <TabsTrigger value="overview" className="text-[11px] px-1">
              Overview
            </TabsTrigger>
            <TabsTrigger value="services" className="text-[11px] px-1">
              Svcs ({services.length})
            </TabsTrigger>
            <TabsTrigger value="apps" className="text-[11px] px-1">
              Apps ({applications.length})
            </TabsTrigger>
            <TabsTrigger value="connections" className="text-[11px] px-1">
              Links ({neighbors.length})
            </TabsTrigger>
          </TabsList>
        </div>

        <div className="flex-1 min-h-0 overflow-y-auto overflow-x-hidden">
          {/* TAB 1: OVERVIEW */}
          <TabsContent value="overview" className="p-4 space-y-4 mt-0">
            {/* Risk & Leads Summary */}
            {hasRisk && risk && (
              <div className="rounded-md border border-rose-500/40 bg-rose-500/10 p-3 space-y-2">
                <div className="flex items-center justify-between text-xs font-semibold text-rose-200">
                  <span className="flex items-center gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5 text-rose-400" />
                    Risk Signals ({risk.max_severity.toUpperCase()})
                  </span>
                  {caseId && (
                    <Link
                      href={`/organization/${caseId}/detections`}
                      className="text-[11px] underline text-rose-300 hover:text-rose-100"
                    >
                      View Detections
                    </Link>
                  )}
                </div>
                {risk.findings.length > 0 && (
                  <ul className="space-y-1 text-xs text-rose-100/90">
                    {risk.findings.map((f, idx) => (
                      <li key={idx} className="truncate" title={f}>
                        • {f}
                      </li>
                    ))}
                  </ul>
                )}
                {risk.leads.length > 0 && (
                  <ul className="space-y-1 text-xs text-amber-200/90 pt-1 border-t border-rose-500/20">
                    {risk.leads.map((l, idx) => (
                      <li key={idx} className="truncate" title={l}>
                        Lead: {l}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {/* IP Addresses */}
            {nodeData.entity_type !== 'vpn_network' && (
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                    IP Addresses
                  </h4>
                  {ipDisplay !== 'None' && (
                    <button
                      type="button"
                      onClick={handleCopyIps}
                      className="text-[11px] text-muted-foreground hover:text-foreground inline-flex items-center gap-1"
                    >
                      {copiedIp ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-400" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" /> Copy
                        </>
                      )}
                    </button>
                  )}
                </div>
                <div className="text-xs font-mono text-foreground bg-muted/50 border border-border rounded px-2.5 py-2 break-all">
                  {ipDisplay}
                </div>
              </div>
            )}

            {/* System Details */}
            {isEvidence && (
              <div className="grid grid-cols-1 gap-3 text-xs">
                <div className="rounded-md border border-border bg-muted/20 p-2.5 space-y-1.5">
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">Operating System</span>
                    <span className="font-medium text-foreground text-right">
                      {nodeData.os_display_name || 'Unknown'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">Domain / Workgroup</span>
                    <span className="font-medium text-foreground text-right">
                      {nodeData.domain || 'None'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">Services Parsed</span>
                    <span className="font-medium text-foreground">{services.length}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">Applications Parsed</span>
                    <span className="font-medium text-foreground">{applications.length}</span>
                  </div>
                </div>

                {/* Network Interfaces (NICs) */}
                {nodeData.interfaces && nodeData.interfaces.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                      Network Interfaces ({nodeData.interfaces.length})
                    </h4>
                    <div className="space-y-1.5">
                      {nodeData.interfaces.map((iface, idx) => (
                        <div
                          key={`${iface.description}-${idx}`}
                          className="rounded border border-border bg-muted/20 p-2.5 space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span
                              className="text-xs font-medium text-foreground truncate"
                              title={iface.description}
                            >
                              {iface.description}
                            </span>
                            {iface.dhcp_enabled && (
                              <Badge
                                variant="outline"
                                className="text-[10px] bg-emerald-500/15 text-emerald-200 border-emerald-500/40"
                              >
                                DHCP
                              </Badge>
                            )}
                          </div>
                          {iface.mac_address && (
                            <div className="text-[11px] font-mono text-muted-foreground">
                              MAC: {iface.mac_address}
                            </div>
                          )}
                          {iface.ip_addresses.length > 0 && (
                            <div className="text-[11px] font-mono text-foreground">
                              IP: {iface.ip_addresses.join(', ')}
                            </div>
                          )}
                          {iface.gateways.length > 0 && (
                            <div className="text-[11px] font-mono text-muted-foreground">
                              GW: {iface.gateways.join(', ')}
                            </div>
                          )}
                          {iface.dns_servers.length > 0 && (
                            <div className="text-[11px] font-mono text-muted-foreground">
                              DNS: {iface.dns_servers.join(', ')}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Merged Acquisitions */}
                {nodeData.acquisitions && nodeData.acquisitions.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                      Evidence Acquisitions ({nodeData.acquisitions.length})
                    </h4>
                    <div className="space-y-1.5">
                      {nodeData.acquisitions.map((acq) => (
                        <Link
                          key={acq.id}
                          href={
                            caseId
                              ? `/organization/${caseId}/system/${acq.id}`
                              : `/system/${acq.id}`
                          }
                          className="flex items-center justify-between gap-2 rounded border border-border bg-muted/30 hover:bg-muted/60 px-2.5 py-1.5 transition-colors"
                        >
                          <div className="min-w-0">
                            <div className="text-xs font-medium text-foreground truncate">
                              {acq.name}
                            </div>
                            {acq.created_at && (
                              <div className="text-[11px] text-muted-foreground">
                                {formatForensicTimestamp(acq.created_at)}
                              </div>
                            )}
                          </div>
                          <ExternalLink className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        </Link>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Network / Service / App Entity Metadata */}
            {!isEvidence && (
              <div className="space-y-3 text-xs">
                {nodeData.entity_type === 'network' && (
                  <div className="rounded-md border border-border bg-muted/20 p-3 space-y-1.5">
                    {nodeData.subnet_info ? (
                      <>
                        <div className="flex justify-between">
                          <span className="text-muted-foreground">CIDR</span>
                          <span className="font-mono text-foreground">
                            {nodeData.subnet_info.cidr}
                          </span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-muted-foreground">Usable Hosts</span>
                          <span className="text-foreground">
                            {nodeData.subnet_info.usable_hosts}
                          </span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-muted-foreground">Broadcast</span>
                          <span className="font-mono text-foreground">
                            {nodeData.subnet_info.broadcast}
                          </span>
                        </div>
                        {(nodeData.gateway_ips?.length ?? 0) > 0 && (
                          <div className="flex justify-between gap-2">
                            <span className="text-muted-foreground">Gateway(s)</span>
                            <span className="font-mono text-foreground text-right">
                              {nodeData.gateway_ips!.join(', ')}
                            </span>
                          </div>
                        )}
                      </>
                    ) : (
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Gateway</span>
                        <span className="font-mono text-foreground">{nodeData.hostname}</span>
                      </div>
                    )}
                  </div>
                )}

                {nodeData.entity_type === 'vpn_network' && (
                  <div className="rounded-md border border-border bg-muted/20 p-3 space-y-1.5">
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Profile</span>
                      <span className="text-foreground font-medium text-right">
                        {nodeData.hostname}
                      </span>
                    </div>
                    {nodeData.category !== undefined && (
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Network Category</span>
                        <span className="text-foreground">
                          {getCategoryDisplayName(nodeData.category)}
                        </span>
                      </div>
                    )}
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Last Connected</span>
                      <span className="text-foreground">
                        {formatForensicTimestamp(nodeData.date_last_connected)}
                      </span>
                    </div>
                  </div>
                )}

                {(nodeData.node_type === 'service' || nodeData.node_type === 'application') && (
                  <div className="rounded-md border border-border bg-muted/20 p-3 space-y-1.5">
                    {nodeData.vendor && (
                      <div className="flex justify-between gap-2">
                        <span className="text-muted-foreground">Publisher</span>
                        <span className="text-foreground text-right">{nodeData.vendor}</span>
                      </div>
                    )}
                    {nodeData.port && (
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Port / Proto</span>
                        <span className="font-mono text-foreground">
                          {nodeData.protocol ? `${nodeData.protocol}/` : ''}
                          {nodeData.port}
                        </span>
                      </div>
                    )}
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Classification</span>
                      <span className="text-foreground">
                        {getCategoryDisplayName(nodeData.category)}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Observed On</span>
                      <span className="text-foreground">
                        {nodeData.discovery_count || 1} host(s)
                      </span>
                    </div>
                  </div>
                )}

                {/* Observed By / Source Systems */}
                {(nodeData.source_system_details?.length || 0) > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                      Observed By ({nodeData.source_system_details!.length} systems)
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {nodeData.source_system_details!.map((src, idx) =>
                        src.id ? (
                          <Link
                            key={`${src.id}-${idx}`}
                            href={
                              caseId
                                ? `/organization/${caseId}/system/${src.id}`
                                : `/system/${src.id}`
                            }
                            className="inline-flex items-center gap-1 text-[11px] px-2 py-1 rounded bg-muted/50 hover:bg-muted border border-border text-foreground transition-colors"
                          >
                            {src.name}
                            <ExternalLink className="h-2.5 w-2.5 text-muted-foreground" />
                          </Link>
                        ) : (
                          <span
                            key={idx}
                            className="inline-flex items-center text-[11px] px-2 py-1 rounded bg-muted/50 border border-border text-foreground"
                          >
                            {src.name}
                          </span>
                        )
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Forensic Provenance */}
            <div className="pt-2 border-t border-border space-y-2">
              <h4 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                Forensic Artifact Sources
              </h4>
              <div className="flex flex-wrap gap-1.5">
                {(nodeData.artifact_sources && nodeData.artifact_sources.length > 0
                  ? nodeData.artifact_sources
                  : ['Registry']
                ).map((src) => (
                  <Badge
                    key={src}
                    variant="outline"
                    className="text-[11px] bg-muted/40 border-border text-foreground"
                  >
                    {src}
                  </Badge>
                ))}
              </div>
              {caseId && (
                <div className="flex items-center gap-2 pt-1">
                  <Button variant="ghost" size="sm" className="h-7 text-xs px-2" asChild>
                    <Link href={`/organization/${caseId}/filevault`}>
                      <FolderLock className="h-3.5 w-3.5 mr-1.5" />
                      FileVault
                    </Link>
                  </Button>
                  <Button variant="ghost" size="sm" className="h-7 text-xs px-2" asChild>
                    <Link href={`/organization/${caseId}/incident-timeline`}>
                      Timeline
                    </Link>
                  </Button>
                </div>
              )}
            </div>
          </TabsContent>

          {/* TAB 2: SERVICES & PORTS */}
          <TabsContent value="services" className="p-4 space-y-3 mt-0">
            <div className="relative">
              <Search className="h-3.5 w-3.5 absolute left-2.5 top-2.5 text-muted-foreground" />
              <Input
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Filter services, ports, rules..."
                className="h-8 pl-8 text-xs"
              />
            </div>

            {filteredServices.length === 0 ? (
              <div className="rounded-md border border-dashed border-border p-4 text-center text-xs text-muted-foreground space-y-1">
                <Cog className="h-5 w-5 mx-auto opacity-60" />
                <p>No parsed inbound services or firewall listeners for this node yet.</p>
                <p className="text-[11px]">
                  Services populate from Windows Firewall rules, RDP policy, and UAL artifacts.
                </p>
              </div>
            ) : (
              <div className="space-y-2">
                {filteredServices.map((svc, idx) => (
                  <div
                    key={`${svc.name}-${svc.port || ''}-${svc.protocol || ''}-${idx}`}
                    className="rounded-md border border-border bg-muted/20 p-2.5 space-y-1 min-w-0"
                  >
                    <div className="flex items-center justify-between gap-2 min-w-0">
                      <span className="text-xs font-medium text-foreground truncate min-w-0" title={svc.name}>
                        {svc.name}
                      </span>
                      <div className="flex items-center gap-1 shrink-0">
                        {svc.port && (
                          <Badge
                            variant="outline"
                            className="text-[10px] font-mono bg-indigo-500/15 text-indigo-200 border-indigo-500/40"
                          >
                            {svc.protocol ? `${svc.protocol}/` : ''}
                            {svc.port}
                          </Badge>
                        )}
                        <Badge
                          variant="outline"
                          className="text-[10px] bg-muted text-muted-foreground border-border"
                        >
                          {svc.source}
                        </Badge>
                      </div>
                    </div>
                    {svc.app_path && (
                      <div
                        className="text-[11px] font-mono text-muted-foreground break-all"
                        title={svc.app_path}
                      >
                        {svc.app_path}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </TabsContent>

          {/* TAB 3: APPLICATIONS */}
          <TabsContent value="apps" className="p-4 space-y-3 mt-0">
            <div className="relative">
              <Search className="h-3.5 w-3.5 absolute left-2.5 top-2.5 text-muted-foreground" />
              <Input
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Filter applications, vendors, paths..."
                className="h-8 pl-8 text-xs"
              />
            </div>

            {filteredApps.length === 0 ? (
              <div className="rounded-md border border-dashed border-border p-4 text-center text-xs text-muted-foreground space-y-1">
                <AppWindow className="h-5 w-5 mx-auto opacity-60" />
                <p>No parsed applications for this node yet.</p>
                <p className="text-[11px]">
                  Applications populate automatically from parsed Amcache and SRUM artifacts.
                </p>
              </div>
            ) : (
              <div className="space-y-2">
                {filteredApps.map((app, idx) => (
                  <div
                    key={`${app.name}-${idx}`}
                    className="rounded-md border border-border bg-muted/20 p-2.5 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-foreground truncate" title={app.name}>
                        {app.name}
                      </span>
                      <div className="flex items-center gap-1 shrink-0">
                        {app.network_active && (
                          <Badge
                            variant="outline"
                            className="text-[10px] bg-cyan-500/15 text-cyan-200 border-cyan-500/40"
                          >
                            Net Active
                          </Badge>
                        )}
                        {app.category === 'rmm_remote' && (
                          <Badge
                            variant="outline"
                            className="text-[10px] bg-amber-500/15 text-amber-200 border-amber-500/40"
                          >
                            Remote/RMM
                          </Badge>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span className="truncate">
                        {app.vendor || getCategoryDisplayName(app.category)}
                        {app.version ? ` · v${app.version}` : ''}
                      </span>
                      <span className="shrink-0">{app.source}</span>
                    </div>
                    {app.network_active && ((app.bytes_sent || 0) + (app.bytes_received || 0) > 0) && (
                      <div className="text-[10px] font-mono text-cyan-300/90">
                        ↑ {formatBytes(app.bytes_sent)} · ↓ {formatBytes(app.bytes_received)}
                      </div>
                    )}
                    {app.path && (
                      <div
                        className="text-[10px] font-mono text-muted-foreground/80 truncate"
                        title={app.path}
                      >
                        {app.path}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </TabsContent>

          {/* TAB 4: CONNECTIONS & GRAPH LINKS */}
          <TabsContent value="connections" className="p-4 space-y-2 mt-0">
            {neighbors.length === 0 ? (
              <div className="rounded-md border border-dashed border-border p-4 text-center text-xs text-muted-foreground">
                No visible topology edges for {nodeData.hostname} under the current layer filters.
              </div>
            ) : (
              neighbors.map(({ edge, direction, node }) => {
                const NeighborIcon = getNodeIcon(node.type);
                return (
                  <button
                    key={`${edge.id}-${node.id}`}
                    type="button"
                    onClick={() => onSelectNode?.(node.id)}
                    className="w-full text-left rounded-md border border-border bg-muted/20 hover:bg-muted/50 p-2.5 transition-colors flex items-center justify-between gap-2"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <NeighborIcon className="h-4 w-4 text-primary shrink-0" />
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-foreground truncate">
                          {node.data.hostname}
                        </div>
                        <div className="text-[11px] text-muted-foreground flex items-center gap-1">
                          <span>{direction === 'outgoing' ? '→' : '←'}</span>
                          <span>{getEdgeTypeDisplayName(edge.type)}</span>
                        </div>
                      </div>
                    </div>
                    <ArrowRight className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                  </button>
                );
              })
            )}
            <div className="pt-2 text-[11px] text-muted-foreground">
              Node ID: <span className="font-mono">{nodeId}</span>
            </div>
          </TabsContent>
        </div>
      </Tabs>
    </aside>
  );
};
