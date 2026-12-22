'use client';

import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import {
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Copy,
  ExternalLink,
  Loader2,
  Search,
  Server,
  Shield,
  Users,
  X,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  ToggleGroup,
  ToggleGroupItem,
} from '@/components/ui/toggle-group';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { getArtifactInfo } from '@/lib/artifacts';
import { IdentityEventDetails } from '@/components/IdentityEventDetails';
import { ResizableSheetBody } from '@/components/ResizableSheetBody';
import { useResizableSidebarWidth } from '@/hooks/use-resizable-sidebar-width';
import {
  type OrganizationIdentity,
  type IdentityFilter,
  type IdentityListResponse,
  compactSystemLabel,
  formatArtifactSourceLabel,
  formatTimestamp,
  parseDomainUser,
  isMachineIdentity,
  formatAccountType,
  eventSummary,
  artifactTypeFromHit,
  truncateSidMiddle,
} from '@/lib/identity';
import { apiFetch } from '@/lib/api-client';
import { cn } from '@/lib/utils';

interface System {
  id: number;
  name: string;
  hostname?: string;
  system_info_extracted?: boolean;
}

function getSystemDisplayName(system: System): string {
  if (system.system_info_extracted && system.hostname) {
    return system.hostname;
  }
  return system.name;
}

interface IdentityInventoryPanelProps {
  organizationId: number;
  systems: System[];
}

type SortKey = 'display_name' | 'systems' | 'first_seen' | 'last_seen' | 'high_privilege';
type SortDir = 'asc' | 'desc';
type AccountTypeFilter = 'all' | 'domain' | 'local' | 'unknown';

function accountTypeBadgeClass(accountType: string): string {
  switch (accountType) {
    case 'domain':
      return 'border-blue-500/30 bg-blue-500/10 text-blue-300';
    case 'local':
      return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300';
    case 'machine':
      return 'border-slate-500/30 bg-slate-500/10 text-slate-300';
    default:
      return 'border-border bg-muted/40 text-muted-foreground';
  }
}

export const IdentityInventoryPanel: React.FC<IdentityInventoryPanelProps> = ({
  organizationId,
  systems,
}) => {
  const router = useRouter();
  const searchParams = useSearchParams();
  const initialQ = searchParams?.get('q')?.trim() ?? '';

  const [identities, setIdentities] = useState<OrganizationIdentity[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [filteredCount, setFilteredCount] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [userCount, setUserCount] = useState(0);
  const [machineCount, setMachineCount] = useState(0);
  const [domainCount, setDomainCount] = useState(0);
  const [localCount, setLocalCount] = useState(0);
  const [highPrivilegeCount, setHighPrivilegeCount] = useState(0);
  const [availableSources, setAvailableSources] = useState<string[]>([]);
  const [identityFilter, setIdentityFilter] = useState<IdentityFilter>('users_only');
  const [accountTypeFilter, setAccountTypeFilter] = useState<AccountTypeFilter>('all');
  const [highPrivilegeOnly, setHighPrivilegeOnly] = useState(false);
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [sortKey, setSortKey] = useState<SortKey>('last_seen');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [searchInput, setSearchInput] = useState(initialQ);
  const [searchQuery, setSearchQuery] = useState(initialQ);
  const [loading, setLoading] = useState(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState(false);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [copiedSidKey, setCopiedSidKey] = useState<string | null>(null);
  const [activityHits, setActivityHits] = useState<Record<string, unknown>[]>([]);
  const [activityTotal, setActivityTotal] = useState(0);
  const [activityLoading, setActivityLoading] = useState(false);
  const [expandedActivityIndex, setExpandedActivityIndex] = useState<number | null>(null);
  const {
    width: drawerWidth,
    setWidth: setDrawerWidth,
    dragging: drawerDragging,
    setDragging: setDrawerDragging,
  } = useResizableSidebarWidth('fe.identity-sidebar.width', 560);
  const selectedRowRef = useRef<HTMLTableRowElement | null>(null);
  const listContainerRef = useRef<HTMLDivElement | null>(null);
  const identitiesRef = useRef<OrganizationIdentity[]>([]);
  const selectedIdRef = useRef<number | null>(null);
  identitiesRef.current = identities;
  selectedIdRef.current = selectedId;

  const systemNameToDisplay = useMemo(() => {
    const map = new Map<string, string>();
    systems.forEach((s) => map.set(s.name, getSystemDisplayName(s)));
    return map;
  }, [systems]);

  const sortParam = useMemo(() => {
    const prefix = sortDir === 'desc' ? '-' : '';
    return `${prefix}${sortKey}`;
  }, [sortKey, sortDir]);

  const selectedIdentity = useMemo(
    () => identities.find((i) => i.id === selectedId) ?? null,
    [identities, selectedId]
  );

  const hasActiveFilters = useMemo(
    () =>
      Boolean(searchQuery) ||
      highPrivilegeOnly ||
      accountTypeFilter !== 'all' ||
      sourceFilter !== 'all' ||
      identityFilter !== 'users_only',
    [searchQuery, highPrivilegeOnly, accountTypeFilter, sourceFilter, identityFilter]
  );

  const copySid = useCallback(async (sid: string, key: string) => {
    try {
      await navigator.clipboard.writeText(sid);
      setCopiedSidKey(key);
      window.setTimeout(() => {
        setCopiedSidKey((prev) => (prev === key ? null : prev));
      }, 1600);
    } catch {
      // Clipboard may be unavailable in non-HTTPS contexts.
    }
  }, []);

  const fetchIdentities = useCallback(async () => {
    if (!organizationId) return;
    setLoading(true);
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: String(pageSize),
        filter: identityFilter,
        sort: sortParam,
      });
      if (searchQuery) params.set('q', searchQuery);
      if (highPrivilegeOnly) params.set('high_privilege', 'true');
      if (accountTypeFilter !== 'all' && identityFilter !== 'machine_only') {
        params.set('account_type', accountTypeFilter);
      }
      if (sourceFilter !== 'all') params.set('source', sourceFilter);

      const res = await apiFetch(
        `/api/organizations/${organizationId}/identities/?${params}`
      );
      if (!res.ok) throw new Error('Failed to fetch identities');
      const data = (await res.json()) as IdentityListResponse;
      setIdentities(Array.isArray(data.results) ? data.results : []);
      setTotalCount(
        typeof data.total_count === 'number' ? data.total_count : data.count ?? 0
      );
      setFilteredCount(typeof data.count === 'number' ? data.count : 0);
      setPage(typeof data.page === 'number' ? data.page : 1);
      if (typeof data.user_count === 'number') setUserCount(data.user_count);
      if (typeof data.machine_count === 'number') setMachineCount(data.machine_count);
      if (typeof data.domain_count === 'number') setDomainCount(data.domain_count);
      if (typeof data.local_count === 'number') setLocalCount(data.local_count);
      if (typeof data.high_privilege_count === 'number') {
        setHighPrivilegeCount(data.high_privilege_count);
      }
      if (Array.isArray(data.available_sources)) {
        setAvailableSources(data.available_sources);
      }
    } catch (e) {
      console.error(e);
      setIdentities([]);
      setFilteredCount(0);
    } finally {
      setLoading(false);
      setHasLoadedOnce(true);
    }
  }, [
    organizationId,
    page,
    pageSize,
    identityFilter,
    accountTypeFilter,
    highPrivilegeOnly,
    sourceFilter,
    sortParam,
    searchQuery,
  ]);

  useEffect(() => {
    void fetchIdentities();
  }, [fetchIdentities]);

  useEffect(() => {
    const q = searchParams?.get('q')?.trim() ?? '';
    setSearchInput(q);
    setSearchQuery(q);
    setPage(1);
  }, [searchParams]);

  const goToPage = useCallback((newPage: number) => {
    setPage(() => Math.max(1, newPage));
  }, []);

  const handleFilterChange = useCallback((v: IdentityFilter) => {
    setIdentityFilter(v);
    if (v === 'machine_only') {
      setAccountTypeFilter('all');
    }
    setPage(1);
  }, []);

  const clearAllFilters = useCallback(() => {
    setIdentityFilter('users_only');
    setAccountTypeFilter('all');
    setHighPrivilegeOnly(false);
    setSourceFilter('all');
    setSearchInput('');
    setSearchQuery('');
    setPage(1);
  }, []);

  const applySearch = useCallback(() => {
    setSearchQuery(searchInput.trim());
    setPage(1);
  }, [searchInput]);

  const clearSearch = useCallback(() => {
    setSearchInput('');
    setSearchQuery('');
    setPage(1);
  }, []);

  const fetchActivity = useCallback(
    async (identityId: number) => {
      if (!organizationId || !identityId) return;
      setActivityLoading(true);
      try {
        const url = `/api/organizations/${organizationId}/identities/${identityId}/activity/?size=10`;
        const res = await apiFetch(url);
        if (!res.ok) throw new Error('Failed to fetch activity');
        const data = await res.json();
        setActivityHits(data.hits ?? []);
        setActivityTotal(data.total ?? 0);
      } catch (e) {
        console.error(e);
        setActivityHits([]);
        setActivityTotal(0);
      } finally {
        setActivityLoading(false);
      }
    },
    [organizationId]
  );

  useEffect(() => {
    if (selectedId != null) {
      void fetchActivity(selectedId);
      setExpandedActivityIndex(null);
    } else {
      setActivityHits([]);
      setActivityTotal(0);
    }
  }, [selectedId, fetchActivity]);

  const pageStart = filteredCount === 0 ? 0 : (page - 1) * pageSize + 1;
  const pageEnd = Math.min(page * pageSize, filteredCount);
  const totalPages = Math.max(1, Math.ceil(filteredCount / pageSize));
  const hasPrev = page > 1;
  const hasNext = page < totalPages;

  useEffect(() => {
    selectedRowRef.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }, [selectedId]);

  useEffect(() => {
    const onDocKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      const list = identitiesRef.current;
      if (list.length === 0) return;
      const target = e.target as Node;
      if (
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        (target instanceof HTMLElement && target.isContentEditable)
      ) {
        return;
      }
      e.preventDefault();
      const current = selectedIdRef.current;
      const idx = list.findIndex((i) => i.id === current);
      if (e.key === 'ArrowDown') {
        const nextIdx = idx < 0 ? 0 : Math.min(idx + 1, list.length - 1);
        setSelectedId(list[nextIdx].id);
      } else {
        const prevIdx = idx <= 0 ? list.length - 1 : idx - 1;
        setSelectedId(list[prevIdx].id);
      }
    };
    document.addEventListener('keydown', onDocKeyDown, true);
    return () => document.removeEventListener('keydown', onDocKeyDown, true);
  }, []);

  const handleListKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      if (identities.length === 0) return;
      e.preventDefault();
      const idx = identities.findIndex((i) => i.id === selectedId);
      if (e.key === 'ArrowDown') {
        const nextIdx = idx < 0 ? 0 : Math.min(idx + 1, identities.length - 1);
        setSelectedId(identities[nextIdx].id);
      } else {
        const prevIdx = idx <= 0 ? identities.length - 1 : idx - 1;
        setSelectedId(identities[prevIdx].id);
      }
    },
    [identities, selectedId]
  );

  const handleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir(
        key === 'last_seen' || key === 'systems' || key === 'high_privilege'
          ? 'desc'
          : 'asc'
      );
    }
    setPage(1);
  };

  const SortHeader = ({
    columnKey,
    label,
    align = 'left',
    title,
  }: {
    columnKey: SortKey;
    label: string;
    align?: 'left' | 'right';
    title?: string;
  }) => {
    const active = sortKey === columnKey;
    return (
      <th
        title={title}
        className={cn(
          'py-2.5 px-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground cursor-pointer hover:text-foreground select-none whitespace-nowrap',
          align === 'right' ? 'text-right' : 'text-left'
        )}
        onClick={() => handleSort(columnKey)}
      >
        <span
          className={cn(
            'inline-flex items-center gap-1',
            align === 'right' && 'justify-end'
          )}
        >
          {label}
          {active ? (
            sortDir === 'asc' ? (
              <ChevronUp className="h-3.5 w-3.5 shrink-0 text-foreground" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-foreground" />
            )
          ) : (
            <ArrowUpDown className="h-3 w-3 shrink-0 opacity-40" aria-hidden />
          )}
        </span>
      </th>
    );
  };

  const showInitialSkeleton = loading && !hasLoadedOnce;

  return (
    <TooltipProvider>
      <div className="space-y-4">
        {/* 4-card clickable KPI strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {showInitialSkeleton ? (
            Array.from({ length: 4 }).map((_, i) => (
              <Card key={i} className="bg-card border-border">
                <CardContent className="p-4 space-y-2">
                  <Skeleton className="h-4 w-28" />
                  <Skeleton className="h-7 w-16" />
                  <Skeleton className="h-3 w-36" />
                </CardContent>
              </Card>
            ))
          ) : (
            <>
              <button
                type="button"
                onClick={() => {
                  setIdentityFilter('all');
                  setAccountTypeFilter('all');
                  setHighPrivilegeOnly(false);
                  setPage(1);
                }}
                className={cn(
                  'rounded-lg border bg-card p-4 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  identityFilter === 'all' && !highPrivilegeOnly && accountTypeFilter === 'all'
                    ? 'border-primary/60'
                    : 'border-border'
                )}
              >
                <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                  <span>Total Identities</span>
                  <Users className="h-4 w-4 text-muted-foreground" />
                </div>
                <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
                  {totalCount}
                </div>
                <div className="mt-0.5 text-xs text-muted-foreground">
                  All evidence-derived accounts
                </div>
              </button>

              <button
                type="button"
                onClick={() => {
                  setHighPrivilegeOnly((prev) => !prev);
                  if (!highPrivilegeOnly && identityFilter === 'machine_only') {
                    setIdentityFilter('all');
                  }
                  setPage(1);
                }}
                className={cn(
                  'rounded-lg border bg-card p-4 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  highPrivilegeOnly
                    ? 'border-destructive/70 bg-destructive/5'
                    : highPrivilegeCount > 0
                      ? 'border-border'
                      : 'border-border'
                )}
              >
                <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                  <span>High Privilege</span>
                  <Shield
                    className={cn(
                      'h-4 w-4',
                      highPrivilegeCount > 0 ? 'text-destructive' : 'text-muted-foreground'
                    )}
                  />
                </div>
                <div
                  className={cn(
                    'mt-2 text-2xl font-semibold tabular-nums',
                    highPrivilegeCount > 0 ? 'text-destructive' : 'text-foreground'
                  )}
                >
                  {highPrivilegeCount}
                </div>
                <div className="mt-0.5 text-xs text-muted-foreground">
                  {highPrivilegeOnly ? 'Filter active · click to clear' : 'Sensitive Se* privileges observed'}
                </div>
              </button>

              <button
                type="button"
                onClick={() => {
                  setIdentityFilter('users_only');
                  setPage(1);
                }}
                className={cn(
                  'rounded-lg border bg-card p-4 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  identityFilter === 'users_only' && !highPrivilegeOnly
                    ? 'border-primary/60'
                    : 'border-border'
                )}
              >
                <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                  <span>User Accounts</span>
                  <Users className="h-4 w-4 text-primary" />
                </div>
                <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
                  {userCount}
                </div>
                <div className="mt-0.5 text-xs text-muted-foreground tabular-nums">
                  {domainCount} domain · {localCount} local
                </div>
              </button>

              <button
                type="button"
                onClick={() => {
                  setIdentityFilter('machine_only');
                  setAccountTypeFilter('all');
                  setPage(1);
                }}
                className={cn(
                  'rounded-lg border bg-card p-4 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  identityFilter === 'machine_only' ? 'border-primary/60' : 'border-border'
                )}
              >
                <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                  <span>Machine Accounts</span>
                  <Server className="h-4 w-4 text-muted-foreground" />
                </div>
                <div className="mt-2 text-2xl font-semibold tabular-nums text-foreground">
                  {machineCount}
                </div>
                <div className="mt-0.5 text-xs text-muted-foreground">
                  Computer ($) accounts
                </div>
              </button>
            </>
          )}
        </div>

        {/* Single-row toolbar + single-surface table */}
        {(hasLoadedOnce && (totalCount > 0 || searchQuery || highPrivilegeOnly || accountTypeFilter !== 'all' || sourceFilter !== 'all')) && (
          <div className="space-y-3">
            <div className="flex flex-wrap lg:flex-nowrap items-center justify-between gap-2">
              <div className="flex flex-wrap lg:flex-nowrap items-center gap-1.5 min-w-0">
                <ToggleGroup
                  type="single"
                  value={identityFilter}
                  onValueChange={(v) => v && handleFilterChange(v as IdentityFilter)}
                  className="rounded-md border border-border bg-card p-0.5 shrink-0"
                >
                  <ToggleGroupItem
                    value="users_only"
                    className="h-8 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground whitespace-nowrap"
                  >
                    Users
                    <span className="ml-1 text-muted-foreground tabular-nums">({userCount})</span>
                  </ToggleGroupItem>
                  <ToggleGroupItem
                    value="machine_only"
                    className="h-8 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground whitespace-nowrap"
                  >
                    Machines
                    <span className="ml-1 text-muted-foreground tabular-nums">({machineCount})</span>
                  </ToggleGroupItem>
                  <ToggleGroupItem
                    value="all"
                    className="h-8 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground whitespace-nowrap"
                  >
                    All
                    <span className="ml-1 text-muted-foreground tabular-nums">({totalCount})</span>
                  </ToggleGroupItem>
                </ToggleGroup>

                <Button
                  type="button"
                  size="sm"
                  variant={highPrivilegeOnly ? 'destructive' : 'outline'}
                  className="h-8 gap-1 px-2.5 text-xs shrink-0 whitespace-nowrap"
                  onClick={() => {
                    setHighPrivilegeOnly((prev) => !prev);
                    setPage(1);
                  }}
                >
                  <Shield className="h-3.5 w-3.5 shrink-0" />
                  High priv
                  {highPrivilegeCount > 0 && (
                    <span className={cn('tabular-nums', !highPrivilegeOnly && 'text-muted-foreground')}>
                      ({highPrivilegeCount})
                    </span>
                  )}
                </Button>

                {identityFilter !== 'machine_only' && (
                  <Select
                    value={accountTypeFilter}
                    onValueChange={(v) => {
                      setAccountTypeFilter(v as AccountTypeFilter);
                      setPage(1);
                    }}
                  >
                    <SelectTrigger className="h-8 w-[108px] text-xs bg-card shrink-0">
                      <SelectValue placeholder="Type" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All types</SelectItem>
                      <SelectItem value="domain">Domain</SelectItem>
                      <SelectItem value="local">Local</SelectItem>
                      <SelectItem value="unknown">Unknown</SelectItem>
                    </SelectContent>
                  </Select>
                )}

                {availableSources.length > 0 && (
                  <Select
                    value={sourceFilter}
                    onValueChange={(v) => {
                      setSourceFilter(v);
                      setPage(1);
                    }}
                  >
                    <SelectTrigger className="h-8 w-[118px] text-xs bg-card shrink-0">
                      <SelectValue placeholder="Source" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All sources</SelectItem>
                      {availableSources.map((src) => (
                        <SelectItem key={src} value={src}>
                          {formatArtifactSourceLabel(src)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}

                {hasActiveFilters && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={clearAllFilters}
                    aria-label="Clear filters"
                    className="h-8 px-2 text-xs text-muted-foreground hover:text-foreground shrink-0 whitespace-nowrap"
                  >
                    <X className="h-3.5 w-3.5 mr-1" />
                    Clear
                  </Button>
                )}
              </div>

              <form
                className="flex items-center gap-1.5 w-full lg:w-auto shrink-0"
                onSubmit={(e) => {
                  e.preventDefault();
                  applySearch();
                }}
              >
                <div className="relative flex-1 lg:w-48 xl:w-56">
                  <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
                  <Input
                    value={searchInput}
                    onChange={(e) => setSearchInput(e.target.value)}
                    placeholder="Search name or SID…"
                    className="h-8 pl-8 pr-7 text-xs bg-card"
                    aria-label="Search identities"
                  />
                  {searchInput && (
                    <button
                      type="button"
                      onClick={clearSearch}
                      aria-label="Clear search"
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
                <Button type="submit" variant="secondary" size="sm" className="h-8 px-2.5 text-xs shrink-0">
                  Search
                </Button>
              </form>
            </div>

            <div className="rounded-lg border border-border bg-card overflow-hidden">
              {loading ? (
                <div className="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
                  <Loader2 className="h-4 w-4 animate-spin text-primary" />
                  Refreshing identities…
                </div>
              ) : identities.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-3 py-12 px-6 text-center">
                  <p className="text-sm text-muted-foreground">
                    {searchQuery
                      ? `No identities matched “${searchQuery}”.`
                      : highPrivilegeOnly
                        ? 'No high-privilege identities matched the current filters.'
                        : identityFilter === 'users_only'
                          ? 'No user accounts found for this filter.'
                          : identityFilter === 'machine_only'
                            ? 'No machine accounts found in this organization.'
                            : 'No accounts match the current filters.'}
                  </p>
                  {hasActiveFilters && (
                    <Button variant="outline" size="sm" onClick={clearAllFilters}>
                      Clear filters
                    </Button>
                  )}
                </div>
              ) : (
                <>
                  <div
                    ref={listContainerRef}
                    role="listbox"
                    tabIndex={0}
                    aria-label="Identity list"
                    className="overflow-x-auto outline-none"
                    onKeyDown={handleListKeyDown}
                  >
                    <table className="w-full text-sm">
                      <thead className="border-b border-border bg-muted/25">
                        <tr>
                          <SortHeader columnKey="display_name" label="Identity" />
                          <th className="text-left py-2.5 px-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            SID
                          </th>
                          <th className="text-left py-2.5 px-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            Type
                          </th>
                          <SortHeader columnKey="systems" label="Systems" />
                          <SortHeader columnKey="first_seen" label="First seen" />
                          <SortHeader columnKey="last_seen" label="Last seen" />
                          <th className="text-left py-2.5 px-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            Sources
                          </th>
                          <SortHeader
                            columnKey="high_privilege"
                            label="Grp / Priv"
                            title="Observed groups / observed privileges"
                            align="right"
                          />
                        </tr>
                      </thead>
                      <tbody>
                        {identities.map((identity) => {
                          const parsed = parseDomainUser(identity.display_name);
                          const sysList = (identity.system_names ?? []).map((n) =>
                            compactSystemLabel(systemNameToDisplay.get(n) ?? n)
                          );
                          const sysCount = sysList.length;
                          const sources = identity.artifact_sources ?? [];
                          const privCount = identity.privilege_count ?? 0;
                          const groupCount = identity.group_count ?? 0;
                          const sid = identity.sid?.trim() ?? '';
                          const sidCopyKey = `row-${identity.id}`;

                          return (
                            <tr
                              key={identity.id}
                              ref={selectedId === identity.id ? selectedRowRef : undefined}
                              role="option"
                              aria-selected={selectedId === identity.id}
                              className={cn(
                                'border-b border-border/70 last:border-b-0 hover:bg-muted/40 cursor-pointer transition-colors',
                                selectedId === identity.id &&
                                  'bg-muted/60 shadow-[inset_2px_0_0_0_hsl(var(--primary))]'
                              )}
                              onClick={() => {
                                setSelectedId(identity.id);
                                listContainerRef.current?.focus();
                              }}
                            >
                              <td className="py-2 px-2.5 whitespace-nowrap">
                                <div className="flex items-center gap-1.5 min-w-0 max-w-[200px]">
                                  <div className="min-w-0 truncate">
                                    <span
                                      className="block truncate font-medium text-foreground"
                                      title={identity.display_name || parsed.displayName}
                                    >
                                      {parsed.displayName}
                                    </span>
                                    {parsed.domain && (
                                      <span className="block truncate text-[11px] leading-tight text-muted-foreground">
                                        {parsed.domain}
                                      </span>
                                    )}
                                  </div>
                                  {identity.high_privilege && (
                                    <Tooltip>
                                      <TooltipTrigger asChild>
                                        <Badge
                                          variant="destructive"
                                          className="h-5 px-1.5 text-[10px] font-medium whitespace-nowrap shrink-0"
                                        >
                                          <Shield className="h-2.5 w-2.5 mr-0.5" />
                                          Priv
                                        </Badge>
                                      </TooltipTrigger>
                                      <TooltipContent side="top">
                                        High privilege — sensitive Se* privileges observed in evidence
                                        (not live directory state).
                                      </TooltipContent>
                                    </Tooltip>
                                  )}
                                </div>
                              </td>
                              <td className="py-2 px-2.5 whitespace-nowrap">
                                {sid ? (
                                  <div className="inline-flex items-center gap-1">
                                    <Tooltip>
                                      <TooltipTrigger asChild>
                                        <span className="font-mono text-xs text-muted-foreground tabular-nums">
                                          {truncateSidMiddle(sid)}
                                        </span>
                                      </TooltipTrigger>
                                      <TooltipContent side="top" className="font-mono text-xs">
                                        {sid}
                                      </TooltipContent>
                                    </Tooltip>
                                    <button
                                      type="button"
                                      aria-label={`Copy SID for ${parsed.displayName}`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        void copySid(sid, sidCopyKey);
                                      }}
                                      className="rounded p-0.5 text-muted-foreground/70 hover:text-foreground hover:bg-muted transition-colors"
                                    >
                                      {copiedSidKey === sidCopyKey ? (
                                        <Check className="h-3 w-3 text-emerald-400" />
                                      ) : (
                                        <Copy className="h-3 w-3" />
                                      )}
                                    </button>
                                  </div>
                                ) : (
                                  <span className="text-xs text-muted-foreground">—</span>
                                )}
                              </td>
                              <td className="py-2 px-2.5 whitespace-nowrap">
                                <Badge
                                  variant="outline"
                                  className={cn(
                                    'text-[11px] font-normal px-2 py-0 h-5',
                                    accountTypeBadgeClass(identity.account_type)
                                  )}
                                >
                                  {formatAccountType(identity.account_type)}
                                </Badge>
                              </td>
                              <td className="py-2 px-2.5 whitespace-nowrap text-xs text-muted-foreground tabular-nums">
                                {sysCount > 0 ? (
                                  <Tooltip>
                                    <TooltipTrigger asChild>
                                      <span className="cursor-default hover:text-foreground">
                                        {sysCount} {sysCount === 1 ? 'system' : 'systems'}
                                      </span>
                                    </TooltipTrigger>
                                    <TooltipContent side="top" className="max-w-xs text-xs">
                                      {sysList.join(', ')}
                                    </TooltipContent>
                                  </Tooltip>
                                ) : (
                                  '0 systems'
                                )}
                              </td>
                              <td className="py-2 px-2.5 text-xs text-muted-foreground whitespace-nowrap tabular-nums">
                                {formatTimestamp(identity.first_seen)}
                              </td>
                              <td className="py-2 px-2.5 text-xs text-muted-foreground whitespace-nowrap tabular-nums">
                                {formatTimestamp(identity.last_seen)}
                              </td>
                              <td className="py-2 px-2.5 whitespace-nowrap">
                                {sources.length === 0 ? (
                                  <span className="text-xs text-muted-foreground">—</span>
                                ) : (
                                  <span className="inline-flex flex-nowrap items-center gap-1">
                                    <Badge
                                      variant="outline"
                                      title={formatArtifactSourceLabel(sources[0])}
                                      className="h-5 max-w-[116px] truncate px-1.5 text-[11px] font-normal whitespace-nowrap"
                                    >
                                      {formatArtifactSourceLabel(sources[0])}
                                    </Badge>
                                    {sources.length > 1 && (
                                      <Tooltip>
                                        <TooltipTrigger asChild>
                                          <Badge
                                            variant="secondary"
                                            className="h-5 px-1.5 text-[11px] font-normal whitespace-nowrap shrink-0"
                                          >
                                            +{sources.length - 1}
                                          </Badge>
                                        </TooltipTrigger>
                                        <TooltipContent side="top" className="text-xs">
                                          {sources.map(formatArtifactSourceLabel).join(', ')}
                                        </TooltipContent>
                                      </Tooltip>
                                    )}
                                  </span>
                                )}
                              </td>
                              <td className="py-2 px-2.5 text-right text-xs whitespace-nowrap tabular-nums">
                                <span className="text-muted-foreground">{groupCount}</span>
                                <span className="text-muted-foreground/50 mx-1">/</span>
                                <span
                                  className={cn(
                                    privCount > 0
                                      ? 'font-medium text-amber-400'
                                      : 'text-muted-foreground'
                                  )}
                                >
                                  {privCount}
                                </span>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2.5 text-xs text-muted-foreground">
                    <div className="flex items-center gap-3">
                      <span className="tabular-nums">
                        Showing {pageStart}–{pageEnd} of {filteredCount} account
                        {filteredCount !== 1 ? 's' : ''}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <span>Rows:</span>
                        <Select
                          value={String(pageSize)}
                          onValueChange={(v) => {
                            setPageSize(Number(v));
                            setPage(1);
                          }}
                        >
                          <SelectTrigger className="h-7 w-[68px] text-xs bg-background">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="25">25</SelectItem>
                            <SelectItem value="50">50</SelectItem>
                            <SelectItem value="100">100</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="tabular-nums">
                        Page {page} of {totalPages}
                      </span>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => goToPage(page - 1)}
                        disabled={!hasPrev}
                        className="h-7 px-2 gap-1 text-xs"
                      >
                        <ChevronLeft className="h-3.5 w-3.5" />
                        Prev
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => goToPage(page + 1)}
                        disabled={!hasNext}
                        className="h-7 px-2 gap-1 text-xs"
                      >
                        Next
                        <ChevronRight className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        )}

        {hasLoadedOnce && totalCount === 0 && !hasActiveFilters && (
          <div className="rounded-lg border border-border bg-card py-12 px-6 text-center text-sm text-muted-foreground">
            No identities have been indexed from evidence for this organization yet.
          </div>
        )}

        {/* Upgraded slide-over triage drawer */}
        <Sheet
          open={selectedId !== null}
          onOpenChange={(open) => !open && setSelectedId(null)}
          modal={false}
        >
          <SheetContent
            side="right"
            showOverlay={false}
            showCloseButton={false}
            style={{ width: drawerWidth, maxWidth: '80vw' }}
            className="w-full bg-card border-border text-foreground flex flex-col p-0 sm:max-w-none"
          >
            <ResizableSheetBody
              width={drawerWidth}
              dragging={drawerDragging}
              onWidthChange={setDrawerWidth}
              onDraggingChange={setDrawerDragging}
              resizeLabel="Resize identity panel"
              closeLabel="Close identity panel"
            >
            {selectedIdentity && (() => {
              const parsed = parseDomainUser(selectedIdentity.display_name);
              const sid = selectedIdentity.sid?.trim() ?? '';
              const sysNames = selectedIdentity.system_names ?? [];
              const sourceLabels = Array.from(
                new Set((selectedIdentity.artifact_sources ?? []).map(formatArtifactSourceLabel))
              );
              const privs = selectedIdentity.observed_privileges ?? [];
              const groups = selectedIdentity.observed_groups ?? [];
              const rdpCount = selectedIdentity.rdp_destinations?.length ?? 0;
              const groupCount = selectedIdentity.group_count ?? groups.length;
              const privCount = selectedIdentity.privilege_count ?? privs.length;
              const drawerSidKey = `drawer-${selectedIdentity.id}`;
              const profileBase = `/organization/${organizationId}/identity/${selectedIdentity.id}`;
              const searchHref = `/organization/${organizationId}/search?q=${encodeURIComponent(
                sid || parsed.displayName
              )}`;

              return (
                <>
                  <SheetHeader className="p-5 pb-4 border-b border-border text-left space-y-2.5 shrink-0">
                    <div className="space-y-1">
                      <SheetTitle className="text-foreground text-xl flex items-center gap-2 flex-wrap">
                        <span>{parsed.displayName}</span>
                        <Badge
                          variant="outline"
                          className={cn(
                            'text-[11px] font-normal px-2 py-0 h-5',
                            accountTypeBadgeClass(selectedIdentity.account_type)
                          )}
                        >
                          {formatAccountType(selectedIdentity.account_type)}
                        </Badge>
                        {isMachineIdentity(selectedIdentity) &&
                          selectedIdentity.account_type !== 'machine' && (
                            <Badge variant="secondary" className="h-5 text-[11px] font-normal">
                              <Server className="h-3 w-3 mr-1" />
                              Machine
                            </Badge>
                          )}
                        {selectedIdentity.high_privilege && (
                          <Badge variant="destructive" className="h-5 text-[11px] font-normal">
                            <Shield className="h-3 w-3 mr-1" />
                            High privilege
                          </Badge>
                        )}
                      </SheetTitle>
                      {parsed.domain && (
                        <p className="text-xs text-muted-foreground font-mono">
                          {selectedIdentity.display_name}
                        </p>
                      )}
                    </div>
                    <SheetDescription className="sr-only">
                      Identity triage preview and recent activity highlights
                    </SheetDescription>

                    <div className="flex items-center gap-2 text-xs">
                      <span className="text-muted-foreground">SID:</span>
                      {sid ? (
                        <>
                          <span className="font-mono text-foreground break-all">{sid}</span>
                          <button
                            type="button"
                            aria-label="Copy SID"
                            onClick={() => void copySid(sid, drawerSidKey)}
                            className="rounded p-1 text-muted-foreground hover:text-foreground hover:bg-muted transition-colors shrink-0"
                          >
                            {copiedSidKey === drawerSidKey ? (
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-0.5">
                      <Button
                        size="sm"
                        className="h-8 text-xs"
                        onClick={() => router.push(profileBase)}
                      >
                        <ExternalLink className="h-3.5 w-3.5 mr-1.5" />
                        Open full profile
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-8 text-xs"
                        onClick={() => router.push(searchHref)}
                      >
                        <Search className="h-3.5 w-3.5 mr-1.5" />
                        Search events
                      </Button>
                    </div>
                  </SheetHeader>

                  <div className="flex-1 overflow-auto min-h-0">
                    {/* At-a-glance triage counts */}
                    <div className="grid grid-cols-4 gap-2 p-4 border-b border-border bg-muted/20">
                      <button
                        type="button"
                        onClick={() => router.push(`${profileBase}?tab=activity`)}
                        className="rounded-md border border-border bg-card px-2.5 py-2 text-left transition-colors hover:bg-muted/50"
                      >
                        <div className="text-[11px] text-muted-foreground">Events</div>
                        <div className="mt-0.5 text-sm font-semibold tabular-nums text-foreground">
                          {activityLoading ? '…' : activityTotal.toLocaleString()}
                        </div>
                      </button>
                      <button
                        type="button"
                        onClick={() => router.push(`${profileBase}?tab=access`)}
                        className="rounded-md border border-border bg-card px-2.5 py-2 text-left transition-colors hover:bg-muted/50"
                      >
                        <div className="text-[11px] text-muted-foreground">Groups</div>
                        <div className="mt-0.5 text-sm font-semibold tabular-nums text-foreground">
                          {groupCount}
                        </div>
                      </button>
                      <button
                        type="button"
                        onClick={() => router.push(`${profileBase}?tab=access`)}
                        className="rounded-md border border-border bg-card px-2.5 py-2 text-left transition-colors hover:bg-muted/50"
                      >
                        <div className="text-[11px] text-muted-foreground">Privileges</div>
                        <div
                          className={cn(
                            'mt-0.5 text-sm font-semibold tabular-nums',
                            privCount > 0 ? 'text-amber-400' : 'text-foreground'
                          )}
                        >
                          {privCount}
                        </div>
                      </button>
                      <button
                        type="button"
                        onClick={() => router.push(`${profileBase}?tab=access`)}
                        className="rounded-md border border-border bg-card px-2.5 py-2 text-left transition-colors hover:bg-muted/50"
                      >
                        <div className="text-[11px] text-muted-foreground">RDP Hosts</div>
                        <div className="mt-0.5 text-sm font-semibold tabular-nums text-foreground">
                          {rdpCount}
                        </div>
                      </button>
                    </div>

                    {/* Triage summary panel */}
                    <div className="p-5 space-y-4 border-b border-border bg-muted/10">
                      <div className="grid grid-cols-2 gap-3 text-xs">
                        <div>
                          <div className="text-muted-foreground">First seen</div>
                          <div className="mt-0.5 text-foreground font-medium tabular-nums">
                            {formatTimestamp(selectedIdentity.first_seen)}
                          </div>
                        </div>
                        <div>
                          <div className="text-muted-foreground">Last seen</div>
                          <div className="mt-0.5 text-foreground font-medium tabular-nums">
                            {formatTimestamp(selectedIdentity.last_seen)}
                          </div>
                        </div>
                      </div>

                      {sysNames.length > 0 && (
                        <div>
                          <div className="text-xs text-muted-foreground mb-1.5">
                            Systems ({sysNames.length})
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {sysNames.map((raw) => {
                              const full = systemNameToDisplay.get(raw) ?? raw;
                              return (
                                <Tooltip key={raw}>
                                  <TooltipTrigger asChild>
                                    <Badge variant="outline" className="text-xs font-normal">
                                      <Server className="h-3 w-3 mr-1 opacity-70" />
                                      {compactSystemLabel(full)}
                                    </Badge>
                                  </TooltipTrigger>
                                  <TooltipContent side="top" className="text-xs">
                                    {full}
                                  </TooltipContent>
                                </Tooltip>
                              );
                            })}
                          </div>
                        </div>
                      )}

                      {sourceLabels.length > 0 && (
                        <div>
                          <div className="text-xs text-muted-foreground mb-1.5">
                            Sources ({sourceLabels.length})
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {sourceLabels.map((label) => (
                              <Badge
                                key={label}
                                variant="secondary"
                                className="text-[11px] font-normal"
                              >
                                {label}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}

                      {privs.length > 0 && (
                        <div>
                          <div className="text-xs text-muted-foreground mb-1.5">
                            Observed privileges ({privs.length})
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {privs.slice(0, 8).map((p, i) => (
                              <Badge
                                key={`${p.name}-${i}`}
                                variant="outline"
                                className="text-[11px] font-mono font-normal border-amber-500/30 bg-amber-500/10 text-amber-300"
                              >
                                <Shield className="h-2.5 w-2.5 mr-1" />
                                {p.name}
                              </Badge>
                            ))}
                            {privs.length > 8 && (
                              <Badge variant="secondary" className="text-[11px] font-normal">
                                +{privs.length - 8} more
                              </Badge>
                            )}
                          </div>
                        </div>
                      )}

                      {groups.length > 0 && (
                        <div>
                          <div className="text-xs text-muted-foreground mb-1.5">
                            Observed groups ({groups.length})
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {groups.slice(0, 8).map((g, i) => (
                              <Badge
                                key={`${g.name}-${i}`}
                                variant="secondary"
                                className="text-[11px] font-normal"
                              >
                                {g.name}
                              </Badge>
                            ))}
                            {groups.length > 8 && (
                              <Badge variant="secondary" className="text-[11px] font-normal">
                                +{groups.length - 8} more
                              </Badge>
                            )}
                          </div>
                        </div>
                      )}
                    </div>

                    {/* Recent highlights (capped to 10 in triage drawer) */}
                    <div className="p-5 space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                          Recent highlights
                        </h3>
                        {!activityLoading && activityHits.length > 0 && (
                          <span className="text-xs text-muted-foreground tabular-nums">
                            {activityTotal.toLocaleString()} total (latest{' '}
                            {activityHits.length})
                          </span>
                        )}
                      </div>

                      {activityLoading && (
                        <div className="flex justify-center py-8">
                          <Loader2 className="h-6 w-6 animate-spin text-primary" />
                        </div>
                      )}
                      {!activityLoading && activityHits.length === 0 && (
                        <p className="text-muted-foreground text-sm py-4">
                          No activity records found in evidence for this identity.
                        </p>
                      )}
                      {!activityLoading && activityHits.length > 0 && (
                        <>
                          <div className="divide-y divide-border rounded-md border border-border overflow-hidden">
                            {activityHits.map((hit, index) => {
                              const ts = (hit['@timestamp'] as string) ?? '';
                              const rawSystemName = (hit.system_name as string) ?? '—';
                              const fullSystemName =
                                systemNameToDisplay.get(rawSystemName) ?? rawSystemName;
                              const artifactKey = artifactTypeFromHit(hit);
                              const info = getArtifactInfo(artifactKey);
                              const Icon = info.icon;
                              const isExpanded = expandedActivityIndex === index;

                              return (
                                <div key={index} className="p-3 space-y-2 hover:bg-muted/25">
                                  <div className="flex items-center justify-between gap-2">
                                    <div className="flex items-center gap-2 min-w-0 flex-wrap">
                                      <span className="text-xs text-muted-foreground whitespace-nowrap tabular-nums">
                                        {formatTimestamp(ts)}
                                      </span>
                                      <span
                                        className="text-xs text-foreground truncate max-w-[140px]"
                                        title={fullSystemName}
                                      >
                                        {compactSystemLabel(fullSystemName)}
                                      </span>
                                      <Badge
                                        variant="outline"
                                        className={cn(
                                          'h-5 px-1.5 text-[10px] font-normal whitespace-nowrap',
                                          info.color
                                        )}
                                      >
                                        <Icon className="h-2.5 w-2.5 mr-1" />
                                        {info.name}
                                      </Badge>
                                    </div>
                                    <Button
                                      variant="ghost"
                                      size="sm"
                                      className="h-6 px-2 text-xs text-muted-foreground hover:text-foreground shrink-0"
                                      onClick={() =>
                                        setExpandedActivityIndex(isExpanded ? null : index)
                                      }
                                    >
                                      {isExpanded ? 'Hide' : 'Details'}
                                    </Button>
                                  </div>

                                  <div className="text-xs leading-relaxed break-words text-muted-foreground">
                                    {artifactKey === 'powershell' ? (
                                      <span className="font-mono bg-muted px-2 py-1 rounded border border-border inline-block max-w-full">
                                        {eventSummary(hit)}
                                      </span>
                                    ) : (
                                      eventSummary(hit)
                                    )}
                                  </div>

                                  {isExpanded && (
                                    <IdentityEventDetails
                                      hit={hit}
                                      systemDisplayName={compactSystemLabel(fullSystemName)}
                                    />
                                  )}
                                </div>
                              );
                            })}
                          </div>

                          {activityTotal > activityHits.length && (
                            <Button
                              variant="outline"
                              size="sm"
                              className="w-full h-9 text-xs justify-between"
                              onClick={() => router.push(`${profileBase}?tab=activity`)}
                            >
                              <span>
                                Inspect all {activityTotal.toLocaleString()} events &amp; sessions in
                                full profile
                              </span>
                              <ChevronRight className="h-4 w-4 shrink-0" />
                            </Button>
                          )}
                        </>
                      )}
                    </div>
                  </div>
                </>
              );
            })()}
            </ResizableSheetBody>
          </SheetContent>
        </Sheet>
      </div>
    </TooltipProvider>
  );
};

/** @deprecated Use IdentityInventoryPanel */
export const UserActivityPanel = IdentityInventoryPanel;
