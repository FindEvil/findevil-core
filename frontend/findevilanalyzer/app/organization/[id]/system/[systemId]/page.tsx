'use client';

import { useCallback, useEffect, useState } from 'react';
import { useParams, useRouter, useSearchParams } from 'next/navigation';
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Activity,
  Clock,
  Download,
  FileBox,
  HardDrive,
  LayoutDashboard,
  Loader2,
} from "lucide-react";
import { AcquireWizard } from '@/components/acquire/AcquireWizard';
import { AcquisitionsPanel } from '@/components/acquire/AcquisitionsPanel';
import { AcquisitionDetailPanel } from '@/components/acquire/AcquisitionDetailPanel';
import { DiskImageFileListingPanel } from '@/components/DiskImageFileListingPanel';
import { FileVaultTable } from '@/components/FileVault';
import {
  VeeamBackupProvenancePanel,
} from '@/components/VeeamBackupProvenancePanel';
import { HostWorkbenchHeader } from '@/components/host-workbench/HostWorkbenchHeader';
import { HostWorkbenchKpiStrip } from '@/components/host-workbench/HostWorkbenchKpiStrip';
import { HostOverviewTab } from '@/components/host-workbench/HostOverviewTab';
import { HostProcessesTab } from '@/components/host-workbench/HostProcessesTab';
import { HostTimelineTab } from '@/components/host-workbench/HostTimelineTab';
import type {
  HostWorkbenchResponse,
  HostWorkbenchTabId,
} from '@/components/host-workbench/types';
import { apiFetch } from '@/lib/api-client';
import { resolveSystemEsName } from '@/lib/system-detail';

const VALID_TABS = new Set<HostWorkbenchTabId>([
  'overview',
  'processes',
  'timeline',
  'filevault',
  'acquisitions',
  'file-listing',
]);

export default function SystemPage() {
  const params = useParams();
  const router = useRouter();
  const searchParams = useSearchParams();
  const caseId = params?.id;
  const systemIdParam = params?.systemId;
  const systemId = systemIdParam != null ? parseInt(String(systemIdParam), 10) : NaN;

  const [workbench, setWorkbench] = useState<HostWorkbenchResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedAcquisitionId, setSelectedAcquisitionId] = useState<number | null>(null);
  const [acquireOpen, setAcquireOpen] = useState(false);

  const tabParam = searchParams?.get('tab') as HostWorkbenchTabId | null;
  const activeTab: HostWorkbenchTabId =
    tabParam && VALID_TABS.has(tabParam) ? tabParam : 'overview';

  const setActiveTab = useCallback(
    (next: HostWorkbenchTabId) => {
      const sp = new URLSearchParams(searchParams?.toString() ?? '');
      sp.set('tab', next);
      router.replace(`/organization/${caseId}/system/${systemIdParam}?${sp.toString()}`, {
        scroll: false,
      });
    },
    [caseId, router, searchParams, systemIdParam]
  );

  const fetchWorkbench = useCallback(async () => {
    if (!systemIdParam || Number.isNaN(systemId)) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch(`/api/systems/${systemId}/workbench/`);
      if (!res.ok) throw new Error(`Failed to load host workbench (${res.status})`);
      const data = (await res.json()) as HostWorkbenchResponse;
      setWorkbench(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load host');
    } finally {
      setLoading(false);
    }
  }, [systemId, systemIdParam]);

  useEffect(() => {
    void fetchWorkbench();
  }, [fetchWorkbench]);

  if (loading && !workbench) {
    return (
      <div className="flex items-center justify-center min-h-[50vh]">
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" />
          Loading host workbench...
        </div>
      </div>
    );
  }

  if (error || !workbench || caseId == null || Number.isNaN(systemId)) {
    return (
      <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-6 text-sm text-destructive">
        {error || 'Host not found.'}
      </div>
    );
  }

  const { system, kpis } = workbench;
  const showFileListing = Boolean(system.has_file_listing);
  const veeamProvenance = system.veeam_backup_provenance ?? null;
  const esSystemName = resolveSystemEsName(system);
  const effectiveTab: HostWorkbenchTabId =
    activeTab === 'file-listing' && !showFileListing ? 'overview' : activeTab;

  return (
    <div className="space-y-5">
      <HostWorkbenchHeader
        orgId={String(caseId)}
        systemId={systemId}
        system={system}
        esSystemName={esSystemName}
        onOpenAcquire={() => setAcquireOpen(true)}
      />

      <HostWorkbenchKpiStrip
        kpis={kpis}
        activeTab={effectiveTab}
        onSelectTab={setActiveTab}
      />

      <Tabs
        value={effectiveTab}
        onValueChange={(value) => setActiveTab(value as HostWorkbenchTabId)}
        className="w-full space-y-4"
      >
        <TabsList className="h-auto w-full justify-start gap-1 overflow-x-auto rounded-none border-b border-border bg-transparent p-0">
          <TabsTrigger
            value="overview"
            className="rounded-none border-b-2 border-transparent px-3 py-2 text-xs font-medium data-[state=active]:border-violet-500 data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none"
          >
            <LayoutDashboard className="h-3.5 w-3.5 mr-1.5" />
            Overview
          </TabsTrigger>
          <TabsTrigger
            value="processes"
            className="rounded-none border-b-2 border-transparent px-3 py-2 text-xs font-medium data-[state=active]:border-violet-500 data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none"
          >
            <Activity className="h-3.5 w-3.5 mr-1.5" />
            Processes
            {kpis.processes_total > 0 ? (
              <span className="ml-1.5 text-[11px] text-muted-foreground tabular-nums">
                {kpis.processes_total.toLocaleString()}
              </span>
            ) : null}
          </TabsTrigger>
          <TabsTrigger
            value="timeline"
            className="rounded-none border-b-2 border-transparent px-3 py-2 text-xs font-medium data-[state=active]:border-violet-500 data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none"
          >
            <Clock className="h-3.5 w-3.5 mr-1.5" />
            Timeline
          </TabsTrigger>
          <TabsTrigger
            value="filevault"
            className="rounded-none border-b-2 border-transparent px-3 py-2 text-xs font-medium data-[state=active]:border-violet-500 data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none"
          >
            <FileBox className="h-3.5 w-3.5 mr-1.5" />
            FileVault
            {kpis.filevault_total > 0 ? (
              <span className="ml-1.5 text-[11px] text-muted-foreground tabular-nums">
                {kpis.filevault_total.toLocaleString()}
              </span>
            ) : null}
          </TabsTrigger>
          <TabsTrigger
            value="acquisitions"
            className="rounded-none border-b-2 border-transparent px-3 py-2 text-xs font-medium data-[state=active]:border-violet-500 data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none"
          >
            <Download className="h-3.5 w-3.5 mr-1.5" />
            Acquisitions
          </TabsTrigger>
          {showFileListing ? (
            <TabsTrigger
              value="file-listing"
              className="rounded-none border-b-2 border-transparent px-3 py-2 text-xs font-medium data-[state=active]:border-violet-500 data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none"
            >
              <HardDrive className="h-3.5 w-3.5 mr-1.5" />
              File listing
            </TabsTrigger>
          ) : null}
        </TabsList>

        <TabsContent value="overview" className="mt-0 border-none p-0">
          <HostOverviewTab
            orgId={String(caseId)}
            data={workbench}
            onSelectTab={setActiveTab}
          />
        </TabsContent>

        <TabsContent value="processes" className="mt-0 border-none p-0">
          <HostProcessesTab
            orgId={String(caseId)}
            systemId={systemId}
            esSystemName={esSystemName}
            onSynced={() => void fetchWorkbench()}
          />
        </TabsContent>

        <TabsContent value="timeline" className="mt-0 border-none p-0">
          <HostTimelineTab
            orgId={String(caseId)}
            esSystemName={esSystemName}
            totalRawRecords={kpis.total_raw_es_records}
            events={workbench.timeline_events}
            undatedEvents={workbench.undated_events}
          />
        </TabsContent>

        <TabsContent value="filevault" className="mt-0 border-none p-0">
          <FileVaultTable
            orgId={String(caseId)}
            systemIdFilter={systemId}
            showSettings={false}
            embeddedHostMode
          />
        </TabsContent>

        <TabsContent value="acquisitions" className="mt-0 border-none p-0">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="min-h-0">
              <AcquisitionsPanel
                systemId={systemId}
                mode="page"
                onSelectJob={setSelectedAcquisitionId}
              />
            </div>
            <div className="min-h-0 rounded-lg border border-border bg-card overflow-hidden">
              {selectedAcquisitionId ? (
                <AcquisitionDetailPanel
                  systemId={systemId}
                  jobId={selectedAcquisitionId}
                  onBack={() => setSelectedAcquisitionId(null)}
                />
              ) : (
                <div className="flex items-center justify-center min-h-[12rem] p-6 text-sm text-muted-foreground">
                  Select an acquisition to view parse KPIs and artifact details.
                </div>
              )}
            </div>
          </div>
        </TabsContent>

        {showFileListing ? (
          <TabsContent value="file-listing" className="mt-0 border-none p-0 space-y-4">
            {veeamProvenance ? (
              <VeeamBackupProvenancePanel provenance={veeamProvenance} />
            ) : null}
            <DiskImageFileListingPanel systemId={systemId} />
          </TabsContent>
        ) : null}
      </Tabs>

      <AcquireWizard
        open={acquireOpen}
        onOpenChange={setAcquireOpen}
        organizationId={Number(caseId)}
        preselectedSystemId={systemId}
        preselectedSystemOs={system.os}
        onComplete={() => void fetchWorkbench()}
      />
    </div>
  );
}
