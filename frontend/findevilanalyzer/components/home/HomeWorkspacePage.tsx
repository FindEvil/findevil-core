'use client';

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Activity,
  Building2,
  CheckCircle2,
  ChevronRight,
  Clock,
  Info,
  Loader2,
  Plus,
  Search,
  Server,
  Settings,
  X,
  XCircle,
} from 'lucide-react';
import { toast } from 'react-hot-toast';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Progress } from '@/components/ui/progress';
import { fetchOrganizationsShared } from '@/lib/shared-api-cache';
import { getOrgIcon } from '@/lib/org-icons';
import { orgSearchHref } from '@/lib/org-search-href';
import { resolveSystemEsName } from '@/lib/system-detail';
import { cn } from '@/lib/utils';
import type { Organization } from '@/types/Organization';

interface SystemItem {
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
  organization_id: number;
  organization_name: string;
}

type OrgFilterMode = 'all' | 'with_systems' | 'ingesting';
type OrgSortMode = 'recent' | 'systems' | 'alpha';

const INGESTING_STATUSES = new Set([
  'processing',
  'uploading',
  'extracting',
  'pending',
  'system info ready',
  'scanning files',
  'parsing files',
]);

const READY_STATUSES = new Set([
  'ready',
  'ready for analysis',
  'online',
  'active',
]);

const FAILED_STATUSES = new Set(['failed', 'error']);

function normalizeStatus(status?: string | null): string {
  return (status ?? '').trim().toLowerCase();
}

function getStatusIcon(status: string) {
  const normalized = normalizeStatus(status);
  if (READY_STATUSES.has(normalized)) {
    return <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />;
  }
  if (FAILED_STATUSES.has(normalized)) {
    return <XCircle className="h-4 w-4 shrink-0 text-red-500" />;
  }
  if (normalized === 'system info ready') {
    return <Info className="h-4 w-4 shrink-0 text-cyan-500" />;
  }
  if (normalized === 'pending') {
    return <Clock className="h-4 w-4 shrink-0 text-amber-500" />;
  }
  if (INGESTING_STATUSES.has(normalized)) {
    return <Activity className="h-4 w-4 shrink-0 animate-pulse text-blue-500" />;
  }
  return <Server className="h-4 w-4 shrink-0 text-muted-foreground" />;
}

function getStatusBadgeClasses(status: string): string {
  const normalized = normalizeStatus(status);
  if (READY_STATUSES.has(normalized)) {
    return 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/25';
  }
  if (FAILED_STATUSES.has(normalized)) {
    return 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/25';
  }
  if (normalized === 'system info ready') {
    return 'bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border-cyan-500/25';
  }
  if (normalized === 'pending') {
    return 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/25';
  }
  if (INGESTING_STATUSES.has(normalized)) {
    return 'bg-blue-500/10 text-blue-600 dark:text-blue-400 border-blue-500/25';
  }
  return 'bg-muted text-muted-foreground border-border';
}

function formatShortDate(dateValue?: string | null): string {
  if (!dateValue) return '—';
  const date = new Date(dateValue);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

export default function HomeWorkspacePage() {
  const router = useRouter();
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [orgFilter, setOrgFilter] = useState<OrgFilterMode>('all');
  const [orgSort, setOrgSort] = useState<OrgSortMode>('recent');
  const [showAllOrgs, setShowAllOrgs] = useState(false);
  const [showAllIngest, setShowAllIngest] = useState(false);
  const [showAllSystems, setShowAllSystems] = useState(false);

  useEffect(() => {
    let cancelled = false;

    async function fetchDashboardData() {
      try {
        setLoading(true);
        const data = await fetchOrganizationsShared();
        if (cancelled) return;

        const sorted = [...data].sort(
          (a, b) =>
            new Date(b.last_updated || 0).getTime() -
            new Date(a.last_updated || 0).getTime()
        );
        setOrganizations(sorted);
      } catch (error) {
        console.error('Error fetching dashboard data:', error);
        if (!cancelled) {
          toast.error('Failed to load workspace data');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }

    void fetchDashboardData();
    return () => {
      cancelled = true;
    };
  }, []);

  const allSystems = useMemo<SystemItem[]>(() => {
    const orgUpdatedMap = new Map<number, number>();
    organizations.forEach((org) => {
      orgUpdatedMap.set(org.id, new Date(org.last_updated || 0).getTime());
    });

    const flattened: SystemItem[] = [];
    organizations.forEach((org) => {
      (org.systems ?? []).forEach((system) => {
        flattened.push({
          id: system.id,
          name: system.name,
          hostname: system.hostname,
          folder_path: system.folder_path,
          system_name_for_es: system.system_name_for_es,
          os: system.os,
          ip_address: system.ip_address,
          assigned_analyst: system.assigned_analyst,
          status: system.status,
          processing_progress: system.processing_progress,
          organization_id: org.id,
          organization_name: org.name,
        });
      });
    });

    return flattened.sort((a, b) => {
      const timeDiff =
        (orgUpdatedMap.get(b.organization_id) ?? 0) -
        (orgUpdatedMap.get(a.organization_id) ?? 0);
      if (timeDiff !== 0) return timeDiff;
      return b.id - a.id;
    });
  }, [organizations]);

  const stats = useMemo(() => {
    let ingestingSystems = 0;
    let readySystems = 0;
    let failedSystems = 0;

    allSystems.forEach((system) => {
      const normalized = normalizeStatus(system.status);
      if (INGESTING_STATUSES.has(normalized)) {
        ingestingSystems += 1;
      } else if (READY_STATUSES.has(normalized)) {
        readySystems += 1;
      } else if (FAILED_STATUSES.has(normalized)) {
        failedSystems += 1;
      }
    });

    return {
      totalOrganizations: organizations.length,
      totalSystems: allSystems.length,
      ingestingSystems,
      readySystems,
      failedSystems,
    };
  }, [organizations.length, allSystems]);

  const ingestAndFailedTasks = useMemo(() => {
    return allSystems.filter((system) => {
      const normalized = normalizeStatus(system.status);
      return (
        INGESTING_STATUSES.has(normalized) || FAILED_STATUSES.has(normalized)
      );
    });
  }, [allSystems]);

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const filteredOrgs = useMemo(() => {
    const matched = organizations.filter((org) => {
      const systemsList = org.systems ?? [];
      if (orgFilter === 'with_systems' && systemsList.length === 0) {
        return false;
      }
      if (
        orgFilter === 'ingesting' &&
        !systemsList.some((s) =>
          INGESTING_STATUSES.has(normalizeStatus(s.status))
        )
      ) {
        return false;
      }
      if (!normalizedQuery) return true;
      if (org.name.toLowerCase().includes(normalizedQuery)) return true;
      if (org.description?.toLowerCase().includes(normalizedQuery)) return true;
      return systemsList.some((s) =>
        s.name.toLowerCase().includes(normalizedQuery)
      );
    });

    return [...matched].sort((a, b) => {
      if (orgSort === 'systems') {
        const diff = (b.systems?.length ?? 0) - (a.systems?.length ?? 0);
        if (diff !== 0) return diff;
      } else if (orgSort === 'alpha') {
        return a.name.localeCompare(b.name);
      }
      return (
        new Date(b.last_updated || 0).getTime() -
        new Date(a.last_updated || 0).getTime()
      );
    });
  }, [organizations, orgFilter, orgSort, normalizedQuery]);

  const filteredSystems = useMemo(() => {
    if (!normalizedQuery) return allSystems;
    return allSystems.filter((system) => {
      return (
        system.name.toLowerCase().includes(normalizedQuery) ||
        system.organization_name.toLowerCase().includes(normalizedQuery) ||
        system.ip_address?.toLowerCase().includes(normalizedQuery) ||
        system.os?.toLowerCase().includes(normalizedQuery) ||
        system.status?.toLowerCase().includes(normalizedQuery)
      );
    });
  }, [allSystems, normalizedQuery]);

  const hasActiveOrgFilter = Boolean(normalizedQuery) || orgFilter !== 'all';

  const visibleOrgs =
    hasActiveOrgFilter || showAllOrgs
      ? filteredOrgs
      : filteredOrgs.slice(0, 10);

  const visibleIngestTasks = showAllIngest
    ? ingestAndFailedTasks
    : ingestAndFailedTasks.slice(0, 5);

  const visibleSystems =
    normalizedQuery || showAllSystems
      ? filteredSystems
      : filteredSystems.slice(0, 8);

  if (loading) {
    return (
      <div className="flex min-h-[70vh] items-center justify-center">
        <div className="text-center">
          <Loader2 className="mx-auto mb-3 h-8 w-8 animate-spin text-primary" />
          <p className="text-sm font-medium text-foreground">
            Loading workspaces…
          </p>
          <p className="mt-1 text-xs text-muted-foreground">
            Fetching organizations and endpoint status
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="w-full space-y-5 py-6">
      {/* Compact Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">
            Workspaces
          </h1>
          <p className="mt-0.5 text-sm text-muted-foreground">
            Search artifacts, review findings, and manage your organizations.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 sm:flex-nowrap">
          <div className="relative w-full sm:w-72">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter orgs or systems…"
              aria-label="Filter organizations or systems"
              className="h-9 pl-8 pr-8"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                aria-label="Clear filter"
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          <Button
            onClick={() => router.push('/organizations/new')}
            className="h-9 shrink-0 gap-1.5"
          >
            <Plus className="h-4 w-4" />
            New Organization
          </Button>
        </div>
      </div>

      {/* Full-Width 4-Metric Summary Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-xl border border-border bg-card px-4 py-3.5">
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Organizations</span>
            <Building2 className="h-4 w-4 text-muted-foreground/70" />
          </div>
          <p className="mt-1.5 text-2xl font-semibold tabular-nums text-foreground">
            {stats.totalOrganizations}
          </p>
        </div>

        <div className="rounded-xl border border-border bg-card px-4 py-3.5">
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Systems</span>
            <Server className="h-4 w-4 text-muted-foreground/70" />
          </div>
          <p className="mt-1.5 text-2xl font-semibold tabular-nums text-foreground">
            {stats.totalSystems}
          </p>
        </div>

        <div className="rounded-xl border border-border bg-card px-4 py-3.5">
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Active Ingest</span>
            <Activity
              className={cn(
                'h-4 w-4',
                stats.ingestingSystems > 0
                  ? 'animate-pulse text-blue-500'
                  : 'text-muted-foreground/70'
              )}
            />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <p
              className={cn(
                'text-2xl font-semibold tabular-nums',
                stats.ingestingSystems > 0
                  ? 'text-blue-600 dark:text-blue-400'
                  : 'text-foreground'
              )}
            >
              {stats.ingestingSystems}
            </p>
            {stats.failedSystems > 0 && (
              <span className="text-xs font-medium text-red-600 dark:text-red-400">
                {stats.failedSystems} failed
              </span>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-border bg-card px-4 py-3.5">
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Ready</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-500" />
          </div>
          <p className="mt-1.5 text-2xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
            {stats.readySystems}
          </p>
        </div>
      </div>

      {/* Main 12-Column Asymmetric Command Grid */}
      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
        {/* Left Primary Column: Organizations */}
        <section className="overflow-hidden rounded-xl border border-border bg-card xl:col-span-8">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold text-foreground">
                Organizations
              </h2>
              <Badge
                variant="outline"
                className="h-5 border-border bg-muted/60 px-1.5 text-xs font-medium tabular-nums text-foreground/85"
              >
                {filteredOrgs.length}
              </Badge>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div
                role="group"
                aria-label="Filter organizations"
                className="inline-flex items-center rounded-lg border border-border bg-background/50 p-0.5 text-xs"
              >
                {(
                  [
                    { id: 'all', label: 'All' },
                    { id: 'with_systems', label: 'With systems' },
                    { id: 'ingesting', label: 'Ingesting' },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setOrgFilter(item.id)}
                    className={cn(
                      'rounded-md px-2.5 py-1 font-medium transition-colors',
                      orgFilter === item.id
                        ? 'bg-accent text-accent-foreground'
                        : 'text-muted-foreground hover:text-foreground'
                    )}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              <div
                role="group"
                aria-label="Sort organizations"
                className="hidden items-center rounded-lg border border-border bg-background/50 p-0.5 text-xs sm:inline-flex"
              >
                {(
                  [
                    { id: 'recent', label: 'Recent' },
                    { id: 'systems', label: 'Most systems' },
                    { id: 'alpha', label: 'A–Z' },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setOrgSort(item.id)}
                    className={cn(
                      'rounded-md px-2 py-1 font-medium transition-colors',
                      orgSort === item.id
                        ? 'bg-accent text-accent-foreground'
                        : 'text-muted-foreground hover:text-foreground'
                    )}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => router.push('/organizations')}
                className="h-7 gap-1 text-xs text-muted-foreground hover:text-foreground"
              >
                View all
                <ChevronRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>

          {organizations.length === 0 ? (
            <div className="px-4 py-12 text-center">
              <Building2 className="mx-auto mb-3 h-10 w-10 text-muted-foreground/40" />
              <p className="text-sm font-medium text-foreground">
                No organizations yet
              </p>
              <p className="mt-1 text-xs text-muted-foreground">
                Create your first organization to ingest evidence and investigate endpoints.
              </p>
              <Button
                size="sm"
                className="mt-4 gap-1.5"
                onClick={() => router.push('/organizations/new')}
              >
                <Plus className="h-4 w-4" />
                New Organization
              </Button>
            </div>
          ) : visibleOrgs.length === 0 ? (
            <div className="px-4 py-10 text-center">
              <p className="text-sm font-medium text-foreground">
                {normalizedQuery
                  ? `No organizations match “${searchQuery}”`
                  : 'No organizations match the current filter'}
              </p>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setSearchQuery('');
                  setOrgFilter('all');
                }}
                className="mt-2 text-xs"
              >
                Reset filters
              </Button>
            </div>
          ) : (
            <div className="divide-y divide-border">
              {visibleOrgs.map((org) => {
                const OrgIcon = getOrgIcon(org.id);
                const systemsList = org.systems ?? [];
                const orgIngestCount = systemsList.filter((s) =>
                  INGESTING_STATUSES.has(normalizeStatus(s.status))
                ).length;
                const hasEdr =
                  Boolean(org.falcon_configured) ||
                  (org.setup_state?.connected_integrations?.length ?? 0) > 0;

                return (
                  <div
                    key={org.id}
                    onClick={() =>
                      router.push(`/organization/${org.id}/overview`)
                    }
                    className="group flex cursor-pointer items-center justify-between gap-3 px-4 py-3 transition-colors hover:bg-accent/40"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-3">
                      <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
                        <OrgIcon className="h-4 w-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <Link
                          href={`/organization/${org.id}/overview`}
                          onClick={(e) => e.stopPropagation()}
                          className="block truncate text-sm font-medium text-foreground group-hover:text-primary"
                        >
                          {org.name}
                        </Link>
                        <p className="truncate text-xs text-muted-foreground">
                          {org.description?.trim() || 'No description'}
                        </p>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2 sm:gap-3">
                      {orgIngestCount > 0 && (
                        <Badge
                          variant="outline"
                          className="hidden shrink-0 whitespace-nowrap border-blue-500/25 bg-blue-500/10 font-normal text-blue-600 dark:text-blue-400 md:inline-flex"
                        >
                          {orgIngestCount} ingesting
                        </Badge>
                      )}

                      {hasEdr && (
                        <Badge
                          variant="outline"
                          className="hidden shrink-0 whitespace-nowrap border-border bg-background/50 font-normal text-muted-foreground 2xl:inline-flex"
                        >
                          EDR
                        </Badge>
                      )}

                      {org.storage_configured && (
                        <Badge
                          variant="outline"
                          className="hidden shrink-0 whitespace-nowrap border-border bg-background/50 font-normal text-muted-foreground 2xl:inline-flex"
                        >
                          Cloud storage
                        </Badge>
                      )}

                      <Badge
                        variant="outline"
                        className="shrink-0 whitespace-nowrap border-border bg-muted/50 font-normal tabular-nums text-muted-foreground"
                      >
                        {systemsList.length}{' '}
                        {systemsList.length === 1 ? 'system' : 'systems'}
                      </Badge>

                      <span className="hidden w-24 whitespace-nowrap text-right text-xs tabular-nums text-muted-foreground md:inline">
                        {formatShortDate(org.last_updated)}
                      </span>

                      <div
                        className="flex shrink-0 items-center gap-1"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Button
                          asChild
                          variant="ghost"
                          size="sm"
                          className="h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
                        >
                          <Link href={`/organization/${org.id}/search`}>
                            <Search className="h-3.5 w-3.5" />
                            <span className="hidden sm:inline">Search</span>
                          </Link>
                        </Button>
                        <Button
                          asChild
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-muted-foreground hover:text-foreground"
                          title="Organization settings"
                          aria-label={`${org.name} settings`}
                        >
                          <Link href={`/organization/${org.id}/settings`}>
                            <Settings className="h-3.5 w-3.5" />
                          </Link>
                        </Button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {!hasActiveOrgFilter && filteredOrgs.length > 10 && (
            <div className="border-t border-border px-4 py-2.5 text-center">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setShowAllOrgs((prev) => !prev)}
                className="h-7 text-xs text-muted-foreground hover:text-foreground"
              >
                {showAllOrgs
                  ? 'Show top 10'
                  : `Show all ${filteredOrgs.length} organizations`}
              </Button>
            </div>
          )}
        </section>

        {/* Right Context Rail: Active Ingest + Recent Systems above the fold */}
        <div className="space-y-5 xl:col-span-4">
          {ingestAndFailedTasks.length > 0 && (
            <section className="overflow-hidden rounded-xl border border-border bg-card">
              <div className="flex items-center justify-between border-b border-border px-4 py-3">
                <div className="flex items-center gap-2">
                  <Activity className="h-4 w-4 text-blue-500" />
                  <h2 className="text-sm font-semibold text-foreground">
                    Active Ingest
                  </h2>
                  <Badge
                    variant="outline"
                    className="h-5 border-border bg-muted/60 px-1.5 text-xs font-medium text-foreground/85"
                  >
                    {ingestAndFailedTasks.length}
                  </Badge>
                </div>
                {ingestAndFailedTasks.length > 5 && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => setShowAllIngest((prev) => !prev)}
                    className="h-7 text-xs text-muted-foreground hover:text-foreground"
                  >
                    {showAllIngest
                      ? 'Show fewer'
                      : `Show all (${ingestAndFailedTasks.length})`}
                  </Button>
                )}
              </div>

              <div className="divide-y divide-border">
                {visibleIngestTasks.map((system) => (
                  <Link
                    key={`${system.organization_id}-${system.id}`}
                    href={orgSearchHref(system.organization_id, {
                      host: resolveSystemEsName(system),
                    })}
                    className="block px-4 py-3 transition-colors hover:bg-accent/50"
                  >
                    <div className="flex items-center justify-between gap-2.5">
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        {getStatusIcon(system.status)}
                        <span className="min-w-0 flex-1 truncate text-sm font-medium text-foreground">
                          {system.name}
                        </span>
                      </div>
                      <Badge
                        variant="outline"
                        className={cn(
                          'shrink-0 whitespace-nowrap font-normal',
                          getStatusBadgeClasses(system.status)
                        )}
                      >
                        {system.status}
                      </Badge>
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2 pl-6">
                      <p className="truncate text-xs text-muted-foreground">
                        {system.organization_name}
                      </p>
                      {system.processing_progress > 0 &&
                        system.processing_progress < 100 && (
                          <div className="flex w-20 shrink-0 items-center gap-1.5">
                            <Progress
                              value={system.processing_progress}
                              className="h-1.5"
                            />
                            <span className="text-[11px] tabular-nums text-muted-foreground">
                              {system.processing_progress}%
                            </span>
                          </div>
                        )}
                    </div>
                  </Link>
                ))}
              </div>
            </section>
          )}

          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between border-b border-border px-4 py-3">
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-primary" />
                <h2 className="text-sm font-semibold text-foreground">
                  Recent Systems
                </h2>
                <Badge
                  variant="outline"
                  className="h-5 border-border bg-muted/60 px-1.5 text-xs font-medium text-foreground/85"
                >
                  {filteredSystems.length}
                </Badge>
              </div>
              {!normalizedQuery && filteredSystems.length > 8 && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => setShowAllSystems((prev) => !prev)}
                  className="h-7 text-xs text-muted-foreground hover:text-foreground"
                >
                  {showAllSystems
                    ? 'Show fewer'
                    : `Show all (${filteredSystems.length})`}
                </Button>
              )}
            </div>

            {allSystems.length === 0 ? (
              <div className="px-4 py-8 text-center text-muted-foreground">
                <Server className="mx-auto mb-2.5 h-8 w-8 opacity-40" />
                <p className="text-sm font-medium text-foreground">
                  No systems yet
                </p>
                <p className="mt-1 text-xs">
                  Acquire or upload endpoint evidence inside an organization to see systems here.
                </p>
              </div>
            ) : visibleSystems.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-muted-foreground">
                No systems match &ldquo;{searchQuery}&rdquo;
              </div>
            ) : (
              <div className="divide-y divide-border">
                {visibleSystems.map((system) => (
                  <Link
                    key={`${system.organization_id}-${system.id}`}
                    href={orgSearchHref(system.organization_id, {
                      host: resolveSystemEsName(system),
                    })}
                    className="block px-4 py-2.5 transition-colors hover:bg-accent/50"
                  >
                    <div className="flex items-center justify-between gap-2.5">
                      <div className="flex min-w-0 flex-1 items-center gap-2.5">
                        {getStatusIcon(system.status)}
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-sm font-medium text-foreground">
                            {system.name}
                          </p>
                          <p className="truncate text-xs text-muted-foreground">
                            {system.organization_name}
                            {system.ip_address ? ` · ${system.ip_address}` : ''}
                          </p>
                        </div>
                      </div>
                      <Badge
                        variant="outline"
                        className={cn(
                          'shrink-0 whitespace-nowrap font-normal',
                          getStatusBadgeClasses(system.status)
                        )}
                      >
                        {system.status}
                      </Badge>
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
