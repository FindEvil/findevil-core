import React, { useState, useCallback, useEffect, useMemo } from 'react';
import Link from 'next/link';
import { Sheet, SheetContent, SheetTrigger } from "@/components/ui/sheet";
import { Button } from "@/components/ui/button";
import { Info, Server, Laptop, ExternalLink, Download, HardDrive, ArrowUpRight, Settings } from "lucide-react";
import { cn } from "@/lib/utils";
import { orgSearchHref } from '@/lib/org-search-href';
import {
  formatEdrLastSeen,
  formatEdrLastSeenCompact,
  getEdrLastSeenIso,
  isEdrManagedSystem,
} from '@/lib/edr-system';
import { resolveHostConnectivityLabel } from '@/lib/edr-connectivity';
import {
  fetchSystemDetail,
  hostInfoFromKnownRow,
  resolveSystemEsName,
  type KnownHostRow,
  type SystemInfoResponse,
} from '@/lib/system-detail';
import { Alert, AlertDescription } from "@/components/ui/alert";
import { HostDetailShell, type HostDetailTab } from '@/components/host-detail/HostDetailShell';
import { HostFactGrid, HostSection } from '@/components/host-detail/HostFactGrid';
import { HostNetworkPanel } from '@/components/host-detail/HostNetworkPanel';
import { friendlyHostSource, hostMetadataString } from '@/lib/host-source-label';
import { buildDisplayHostnameHistory } from '@/lib/hostname-history';
import { useHostSidebarWidth } from '@/hooks/use-host-sidebar-width';
import { AcquireWizard } from '@/components/acquire/AcquireWizard';
import { AcquisitionsPanel } from '@/components/acquire/AcquisitionsPanel';
import { AcquisitionDetailPanel } from '@/components/acquire/AcquisitionDetailPanel';
import { FirewallRulesPanel } from '@/components/FirewallRulesPanel';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";

interface SystemInfoSidebarProps {
  systemId: number;
  systemName: string;
  children?: React.ReactNode;
  /** When provided, sidebar is controlled (no trigger). */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  /** Organization id (used for Search deep-links and acquire wizard). */
  caseId?: string;
  /** When true, render only inner content (no Sheet). Parent must wrap in Sheet/SheetContent. */
  contentOnly?: boolean;
  /** Notifies parent while a raw-file upload is in flight (pause case polling). */
  onUploadStateChange?: (uploading: boolean) => void;
  /** Notifies parent when acquisition detail drill-down opens (widen sheet). */
  onAcquisitionDetailChange?: (detailOpen: boolean) => void;
  /** Host facts already on the list row — render immediately if detail GET stalls. */
  initialSystem?: KnownHostRow | null;
}

function hostAgentSummary(info: SystemInfoResponse | null): string {
  if (!info) return "—";
  const sm = (info.system_metadata || {}) as Record<string, unknown>;
  const rawPlatform =
    info.edr_platform ||
    (typeof sm.edr_platform === "string" ? sm.edr_platform : "");
  const platform =
    rawPlatform === "CrowdStrike" ? "Falcon" : rawPlatform === "SentinelOne" ? "S1" : rawPlatform;
  const version =
    typeof sm.edr_agent_version === "string" && sm.edr_agent_version.trim()
      ? sm.edr_agent_version.trim()
      : "";
  if (platform && version) return `${platform} ${version}`;
  if (platform) return platform;
  return "—";
}

const SystemInfoSidebar: React.FC<SystemInfoSidebarProps> = ({
  systemId,
  systemName,
  children,
  open: controlledOpen,
  onOpenChange,
  caseId,
  contentOnly,
  onAcquisitionDetailChange,
  initialSystem,
}) => {
  const isControlled = controlledOpen !== undefined && onOpenChange !== undefined;
  const isContentOnly = contentOnly === true;
  const [systemInfo, setSystemInfo] = useState<SystemInfoResponse | null>(null);
  const [hostLoadError, setHostLoadError] = useState<string | null>(null);
  const [hostRefreshing, setHostRefreshing] = useState(false);
  const [acquireOpen, setAcquireOpen] = useState(false);
  const [addEvidenceOpen, setAddEvidenceOpen] = useState(false);
  const [acquisitionHistoryKey, setAcquisitionHistoryKey] = useState(0);
  const [selectedAcquisitionId, setSelectedAcquisitionId] = useState<number | null>(null);
  const [activeTab, setActiveTab] = useState<HostDetailTab>("overview");
  const { width, setWidth, dragging, setDragging } = useHostSidebarWidth();

  useEffect(() => {
    setActiveTab("overview");
    setSelectedAcquisitionId(null);
  }, [systemId]);

  const fallbackHost = useMemo(
    () => hostInfoFromKnownRow(initialSystem, systemName),
    [initialSystem, systemName],
  );
  const displayInfo = systemInfo ?? fallbackHost;

  useEffect(() => {
    onAcquisitionDetailChange?.(selectedAcquisitionId !== null);
  }, [selectedAcquisitionId, onAcquisitionDetailChange]);

  useEffect(() => {
    const sheets = document.querySelectorAll<HTMLElement>("[data-host-sheet]");
    sheets.forEach((sheet) => {
      sheet.style.width = `${width}px`;
      sheet.style.maxWidth = "80vw";
    });
  }, [width]);

  const fetchSystemInfo = useCallback(async (signal?: AbortSignal) => {
    if (!systemId) {
      setSystemInfo(null);
      setHostLoadError(null);
      setHostRefreshing(false);
      return;
    }
    setHostRefreshing(true);
    try {
      const data = await fetchSystemDetail(systemId, { signal });
      setSystemInfo(data);
      setHostLoadError(null);
    } catch (error) {
      if (signal?.aborted) {
        return;
      }
      console.error('Error fetching system info:', error);
      setHostLoadError(
        'Could not refresh host details. Showing information already on this list.'
      );
    } finally {
      if (!signal?.aborted) {
        setHostRefreshing(false);
      }
    }
  }, [systemId]);

  useEffect(() => {
    if (!systemId) {
      setSystemInfo(null);
      setHostLoadError(null);
      return;
    }
    const controller = new AbortController();
    void fetchSystemInfo(controller.signal);
    return () => controller.abort();
  }, [systemId, fetchSystemInfo]);

  const getSystemType = (osDisplayName: string) => {
    if (!osDisplayName) return null;
    
    const osLower = osDisplayName.toLowerCase();
    if (osLower.includes('server')) {
      return { type: 'Server', icon: Server, color: 'text-orange-400' };
    } else if (osLower.includes('desktop') || osLower.includes('client') || osLower.includes('pro') || osLower.includes('home')) {
      return { type: 'Workstation', icon: Laptop, color: 'text-blue-400' };
    } else {
      return { type: 'Workstation', icon: Laptop, color: 'text-blue-400' }; // Default to workstation
    }
  };

  const effectiveOrgId =
    caseId ||
    (displayInfo?.organization_id != null &&
    Number.isFinite(displayInfo.organization_id)
      ? String(displayInfo.organization_id)
      : null);

  const hasAgentDetails = Boolean(
    displayInfo &&
      (isEdrManagedSystem(displayInfo) ||
        displayInfo.edr_platform ||
        hostMetadataString(displayInfo.system_metadata, "edr_platform") ||
        hostMetadataString(displayInfo.system_metadata, "edr_agent_uuid") ||
        hostMetadataString(displayInfo.system_metadata, "edr_agent_version") ||
        displayInfo.antivirus)
  );

  const agentUuid = displayInfo
    ? hostMetadataString(displayInfo.system_metadata, "edr_agent_uuid")
    : null;

  const fullOsLabel = displayInfo?.os_display_name || displayInfo?.os || "—";
  const domainName =
    displayInfo?.domain?.trim() ||
    displayInfo?.domain_info?.dns_domain?.trim() ||
    displayInfo?.domain_info?.netbios_domain?.trim() ||
    "";
  const workgroupName = displayInfo?.domain_info?.workgroup?.trim() || "";
  const isDomainJoined = Boolean(
    displayInfo?.domain_info?.is_domain_joined &&
      (domainName ||
        displayInfo?.domain_info?.distinguished_name?.trim() ||
        displayInfo?.domain_info?.domain_controller?.trim())
  );
  const domainDisplay = domainName || workgroupName || "—";
  const domainCopyText = domainName || workgroupName || null;
  const domainStatusDisplay = isDomainJoined
    ? "Domain joined"
    : workgroupName
      ? "Workgroup"
      : "—";
  const archValue =
    hostMetadataString(displayInfo?.system_metadata, "os_arch") ||
    hostMetadataString(displayInfo?.system_metadata, "edr_os_arch");
  const archDisplay = archValue || "—";

  // Inner content (header + scrollable body). Used for contentOnly mode and inside Sheet.
  const sidebarBody = selectedAcquisitionId ? (
    <AcquisitionDetailPanel
      systemId={systemId}
      jobId={selectedAcquisitionId}
      onBack={() => setSelectedAcquisitionId(null)}
    />
  ) : (
    <>
      <HostDetailShell
        title={displayInfo?.hostname || displayInfo?.name || systemName}
        typeLabel={
          displayInfo?.os_display_name
            ? getSystemType(displayInfo.os_display_name)?.type ?? null
            : null
        }
        connectivity={resolveHostConnectivityLabel(displayInfo)}
        refreshing={hostRefreshing}
        activeTab={activeTab}
        onActiveTabChange={setActiveTab}
        width={width}
        dragging={dragging}
        onWidthChange={setWidth}
        onDraggingChange={setDragging}
        actions={
          <>
            {effectiveOrgId ? (
              <Button size="sm" variant="default" className="shrink-0" asChild>
                <Link href={`/organization/${effectiveOrgId}/system/${systemId}`}>
                  <ArrowUpRight className="h-4 w-4 mr-1.5" />
                  Open workbench
                </Link>
              </Button>
            ) : null}
            {displayInfo && isEdrManagedSystem(displayInfo) && (() => {
              const sm = (displayInfo.system_metadata || {}) as Record<string, unknown>;
              const onlineRaw =
                typeof sm.edr_online_state === "string"
                  ? sm.edr_online_state.toLowerCase()
                  : "";
              const isOnline = onlineRaw === "online";
              const acquireButton = (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setAcquireOpen(true)}
                >
                  <Download className="h-4 w-4 mr-2" />
                  Acquire
                </Button>
              );
              if (isOnline) {
                return acquireButton;
              }
              return (
                <TooltipProvider>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <span tabIndex={0}>{acquireButton}</span>
                    </TooltipTrigger>
                    <TooltipContent>
                      Host appears offline. You can still open the wizard, but EDR collection requires an online sensor.
                    </TooltipContent>
                  </Tooltip>
                </TooltipProvider>
              );
            })()}
            <Button
              size="sm"
              variant="outline"
              className="shrink-0"
              onClick={() => setAddEvidenceOpen(true)}
            >
              <HardDrive className="h-4 w-4 mr-2" />
              Add evidence
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="shrink-0"
              disabled={!effectiveOrgId}
              onClick={() => {
                if (!effectiveOrgId) return;
                const host = resolveSystemEsName(displayInfo, systemName);
                window.open(
                  orgSearchHref(effectiveOrgId, host ? { host } : {}),
                  '_blank',
                  'noopener,noreferrer'
                );
              }}
            >
              <ExternalLink className="h-4 w-4 mr-2" />
              View timeline
            </Button>
          </>
        }
        summary={[
          { label: "OS", value: fullOsLabel, title: fullOsLabel },
          { label: "Domain", value: domainDisplay, title: domainCopyText || undefined },
          { label: "Agent", value: hostAgentSummary(displayInfo) },
          {
            label: "Last seen",
            value: formatEdrLastSeenCompact(
              displayInfo ? getEdrLastSeenIso(displayInfo) : null
            ),
            title: displayInfo ? formatEdrLastSeen(getEdrLastSeenIso(displayInfo)) : undefined,
          },
        ]}
        overview={
          <div className="space-y-4">
          {hostLoadError ? (
            <Alert>
              <AlertDescription>{hostLoadError}</AlertDescription>
            </Alert>
          ) : null}
          {displayInfo && (
            <HostFactGrid
              facts={[
                {
                  label: "Hostname",
                  value: displayInfo.hostname || displayInfo.name || "—",
                  copyText: displayInfo.hostname || displayInfo.name || null,
                },
                {
                  label: "Type",
                  value: displayInfo.os_display_name
                    ? getSystemType(displayInfo.os_display_name)?.type || "—"
                    : "—",
                },
                {
                  label: "Operating System",
                  value: fullOsLabel,
                  copyText: displayInfo.os_display_name || displayInfo.os || null,
                },
                {
                  label: "OS version",
                  value: displayInfo.os_version || "—",
                  copyText: displayInfo.os_version || null,
                },
                {
                  label: "Domain",
                  value: domainDisplay,
                  copyText: domainCopyText,
                },
                {
                  label: "Domain status",
                  value: domainStatusDisplay,
                },
                {
                  label: "Architecture",
                  value: archDisplay,
                  copyText: archValue,
                },
                {
                  label: "Source",
                  value: friendlyHostSource(
                    displayInfo.system_info_source,
                    displayInfo.edr_platform ||
                      hostMetadataString(displayInfo.system_metadata, "edr_platform")
                  ),
                },
              ]}
            />
          )}
          {displayInfo && (() => {
            const historyRows = buildDisplayHostnameHistory(
              displayInfo.hostname_history,
              displayInfo.hostname || displayInfo.name || systemName,
              {
                osInstallDate: hostMetadataString(
                  displayInfo.system_metadata,
                  "os_install_date"
                ),
              }
            );
            return (
              <HostSection title="Host name history" defaultOpen={true}>
                {historyRows.length > 0 ? (
                  <ul className="space-y-3">
                    {historyRows.map((entry, index) => (
                      <li
                        key={`${entry.hostname}-${entry.source}-${index}`}
                        className="flex flex-col gap-1 border-b border-border pb-3 last:border-0 last:pb-0"
                      >
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-foreground font-medium">
                            {entry.hostname}
                          </span>
                          {entry.isCurrent && (
                            <span className="text-[11px] font-medium px-1.5 py-0.5 rounded bg-primary/10 text-primary border border-primary/20">
                              Current
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-sm text-muted-foreground">
                            {entry.primaryDateFormatted}
                            {entry.ageLabel ? ` · ${entry.ageLabel}` : ''}
                          </span>
                          <span className="text-xs px-2 py-0.5 rounded bg-muted text-muted-foreground">
                            {entry.provenanceLabel}
                          </span>
                        </div>
                        {entry.observedRange && (
                          <span className="text-xs text-muted-foreground">
                            Observed in event logs: {entry.observedRange.firstFormatted} →{' '}
                            {entry.observedRange.lastFormatted}
                            {entry.observedRange.durationLabel
                              ? ` (${entry.observedRange.durationLabel})`
                              : ''}
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm text-muted-foreground italic">
                    No hostname recorded
                  </p>
                )}
              </HostSection>
            );
          })()}
          </div>
        }
        evidence={
          <>
          {displayInfo && (
            <HostSection title="Acquisitions" defaultOpen>
                <AcquisitionsPanel
                  key={acquisitionHistoryKey}
                  systemId={systemId}
                  mode="sidebar"
                  compact
                  onSelectJob={setSelectedAcquisitionId}
                />
            </HostSection>
          )}
          </>
        }
        network={
          <div className="space-y-4">
            {hostLoadError ? (
              <Alert>
                <AlertDescription>{hostLoadError}</AlertDescription>
              </Alert>
            ) : null}
            <HostNetworkPanel
              ipAddresses={displayInfo?.ip_addresses}
              interfaces={displayInfo?.network_interfaces}
              metadata={displayInfo?.system_metadata}
            />
            {displayInfo && (
              <HostSection title="Firewall Rules" defaultOpen>
                <FirewallRulesPanel systemId={systemId} compact />
              </HostSection>
            )}
          </div>
        }
        agent={
          displayInfo && hasAgentDetails ? (
            <HostFactGrid
              facts={[
                {
                  label: "Platform",
                  value: (() => {
                    const platform =
                      displayInfo.edr_platform ||
                      hostMetadataString(displayInfo.system_metadata, "edr_platform");
                    if (platform === "CrowdStrike") return "CrowdStrike Falcon";
                    return platform || "—";
                  })(),
                },
                {
                  label: "Connectivity",
                  value: resolveHostConnectivityLabel(displayInfo) || "—",
                },
                {
                  label: "Last seen",
                  value: formatEdrLastSeen(getEdrLastSeenIso(displayInfo)),
                },
                {
                  label: "Agent version",
                  value:
                    hostMetadataString(displayInfo.system_metadata, "edr_agent_version") ||
                    "—",
                  copyText: hostMetadataString(
                    displayInfo.system_metadata,
                    "edr_agent_version"
                  ),
                },
                {
                  label: "Architecture",
                  value: archDisplay,
                },
                {
                  label: "Agent UUID",
                  value: agentUuid || "—",
                  copyText: agentUuid,
                  mono: Boolean(agentUuid),
                },
                {
                  label: "Antivirus",
                  value: displayInfo.antivirus || "—",
                },
              ]}
            />
          ) : (
            <div className="rounded-lg border border-dashed border-border bg-muted/20 p-5 text-center space-y-2.5">
              <p className="text-sm font-medium text-foreground">
                No EDR agent linked to this host
              </p>
              <p className="text-xs text-muted-foreground max-w-sm mx-auto">
                This host was added via offline evidence or manual import. Connect CrowdStrike Falcon, SentinelOne, or Velociraptor to enable live sensor telemetry and remote acquisitions.
              </p>
              {effectiveOrgId ? (
                <div className="pt-1">
                  <Button variant="outline" size="sm" asChild>
                    <Link href={`/organization/${effectiveOrgId}/settings`}>
                      <Settings className="h-3.5 w-3.5 mr-1.5" />
                      Configure integrations
                    </Link>
                  </Button>
                </div>
              ) : null}
            </div>
          )
        }
      />
        {caseId && (
          <>
            <AcquireWizard
              open={addEvidenceOpen}
              onOpenChange={setAddEvidenceOpen}
              organizationId={Number(caseId)}
              preselectedSystemId={systemId}
              preselectedSystemOs={displayInfo.os}
              addOfflineEvidenceToSystem
              onComplete={() => {
                setAcquisitionHistoryKey((k) => k + 1);
                setSelectedAcquisitionId(null);
                void fetchSystemInfo();
              }}
            />
            <AcquireWizard
              open={acquireOpen}
              onOpenChange={setAcquireOpen}
              organizationId={Number(caseId)}
              preselectedSystemId={systemId}
              preselectedSystemOs={displayInfo.os}
              onComplete={() => {
                setAcquisitionHistoryKey((k) => k + 1);
                setSelectedAcquisitionId(null);
              }}
            />
          </>
        )}
      </>
  );

  if (isContentOnly) {
    return (
      <div className="flex h-full min-h-0 flex-col">
        {sidebarBody}
      </div>
    );
  }

  return (
    <Sheet
      open={isControlled ? controlledOpen : undefined}
      onOpenChange={isControlled ? onOpenChange : undefined}
      modal={false}
    >
      {!isControlled && (
        <SheetTrigger asChild>
          {children ?? <Button variant="ghost" size="sm"><Info className="h-4 w-4" /></Button>}
        </SheetTrigger>
      )}
      <SheetContent
        side="right"
        showOverlay={false}
        showCloseButton={false}
        data-host-sheet=""
        style={{ width, maxWidth: "80vw" }}
        className={cn(
          "w-full bg-card border-border text-foreground flex flex-col p-0 sm:max-w-none [&>button]:text-muted-foreground [&>button]:right-4 [&>button]:top-4 [&>button]:hover:text-foreground",
        )}
      >
        {sidebarBody}
      </SheetContent>
    </Sheet>
  );
};

export default SystemInfoSidebar;
