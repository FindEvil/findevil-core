'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Building2,
  Calendar,
  Loader2,
  Plus,
  Search,
  Server,
  Settings,
  Trash2,
  X,
} from 'lucide-react';
import { toast } from 'react-hot-toast';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { apiFetch } from '@/lib/api-client';
import {
  fetchOrganizationsShared,
  invalidateOrganizationDetailCache,
  invalidateOrganizationsCache,
} from '@/lib/shared-api-cache';
import { getOrgIcon } from '@/lib/org-icons';
import type { Organization } from '@/types/Organization';

function formatShortDate(value?: string | null): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

export default function OrganizationsPage() {
  const router = useRouter();
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');

  useEffect(() => {
    void fetchOrganizations();
  }, []);

  const fetchOrganizations = async (force = false) => {
    try {
      setLoading(true);
      const data = await fetchOrganizationsShared({ force });
      const sorted = [...data].sort(
        (a, b) =>
          new Date(b.last_updated || 0).getTime() -
          new Date(a.last_updated || 0).getTime()
      );
      setOrganizations(sorted);
    } catch (error) {
      console.error('Error fetching organizations:', error);
      toast.error('Failed to load organizations');
    } finally {
      setLoading(false);
    }
  };

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const filteredOrganizations = useMemo(() => {
    if (!normalizedQuery) return organizations;
    return organizations.filter((org) => {
      if (org.name.toLowerCase().includes(normalizedQuery)) return true;
      if (org.description?.toLowerCase().includes(normalizedQuery)) return true;
      return (org.systems ?? []).some((s) =>
        s.name.toLowerCase().includes(normalizedQuery)
      );
    });
  }, [organizations, normalizedQuery]);

  const handleCreateOrganization = () => {
    router.push('/organizations/new');
  };

  const handleDeleteOrganization = async (organizationId: number) => {
    if (
      !confirm(
        'Are you sure you want to delete this organization? This action cannot be undone.'
      )
    ) {
      return;
    }

    try {
      const response = await apiFetch(`/api/organizations/${organizationId}/`, {
        method: 'DELETE',
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => null);
        throw new Error(errorData?.error || 'Failed to delete organization');
      }

      invalidateOrganizationsCache();
      invalidateOrganizationDetailCache(organizationId);
      toast.success('Organization deleted successfully');
      await fetchOrganizations(true);
    } catch (error) {
      console.error('Error deleting organization:', error);
      toast.error(
        error instanceof Error ? error.message : 'Failed to delete organization'
      );
    }
  };

  if (loading) {
    return (
      <div className="flex min-h-[70vh] items-center justify-center">
        <div className="text-center">
          <Loader2 className="mx-auto mb-3 h-8 w-8 animate-spin text-primary" />
          <p className="text-sm font-medium text-foreground">
            Loading organizations…
          </p>
          <p className="mt-1 text-xs text-muted-foreground">
            Fetching workspaces and endpoints
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="w-full space-y-6 py-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-foreground">
              Organizations
            </h1>
            <Badge
              variant="outline"
              className="h-5 border-border bg-muted/60 px-1.5 text-xs font-medium tabular-nums text-foreground/85"
            >
              {filteredOrganizations.length}
            </Badge>
          </div>
          <p className="mt-0.5 text-sm text-muted-foreground">
            Browse, search, and manage your investigation workspaces.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 sm:flex-nowrap">
          <div className="relative w-full sm:w-72">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter organizations or hosts…"
              aria-label="Filter organizations or hosts"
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
            onClick={handleCreateOrganization}
            className="h-9 shrink-0 gap-1.5"
          >
            <Plus className="h-4 w-4" />
            New Organization
          </Button>
        </div>
      </div>

      {organizations.length === 0 ? (
        <Card className="border-border bg-card">
          <CardContent className="p-12 text-center">
            <Building2 className="mx-auto mb-3 h-10 w-10 text-muted-foreground/40" />
            <h2 className="text-base font-semibold text-foreground">
              No organizations yet
            </h2>
            <p className="mt-1 text-sm text-muted-foreground">
              Create your first organization to ingest evidence and investigate endpoints.
            </p>
            <Button onClick={handleCreateOrganization} className="mt-4 gap-1.5">
              <Plus className="h-4 w-4" />
              New Organization
            </Button>
          </CardContent>
        </Card>
      ) : filteredOrganizations.length === 0 ? (
        <Card className="border-border bg-card">
          <CardContent className="p-10 text-center">
            <p className="text-sm font-medium text-foreground">
              No organizations match &ldquo;{searchQuery}&rdquo;
            </p>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setSearchQuery('')}
              className="mt-2 text-xs"
            >
              Clear filter
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filteredOrganizations.map((org) => {
            const OrgIcon = getOrgIcon(org.id);
            const systemsList = org.systems ?? [];
            const hasEdr =
              Boolean(org.falcon_configured) ||
              (org.setup_state?.connected_integrations?.length ?? 0) > 0;

            return (
              <Card
                key={org.id}
                onClick={() => router.push(`/organization/${org.id}/overview`)}
                className="group flex cursor-pointer flex-col justify-between border-border bg-card transition-colors hover:bg-accent/40"
              >
                <CardHeader className="flex flex-row items-start justify-between gap-3 pb-3">
                  <div className="flex min-w-0 flex-1 items-start gap-3">
                    <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
                      <OrgIcon className="h-4 w-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <CardTitle className="truncate text-base font-semibold text-foreground group-hover:text-primary">
                        {org.name}
                      </CardTitle>
                      <p className="mt-0.5 line-clamp-2 text-xs text-muted-foreground">
                        {org.description?.trim() || 'No description'}
                      </p>
                    </div>
                  </div>
                  <div
                    className="flex shrink-0 items-center gap-0.5"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <Button
                      asChild
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7 text-muted-foreground hover:text-foreground"
                      title="Search workspace"
                      aria-label={`Search ${org.name}`}
                    >
                      <Link href={`/organization/${org.id}/search`}>
                        <Search className="h-3.5 w-3.5" />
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
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      onClick={() => void handleDeleteOrganization(org.id)}
                      title="Delete organization"
                      aria-label={`Delete ${org.name}`}
                      className="h-7 w-7 text-muted-foreground opacity-0 transition-opacity hover:bg-destructive/10 hover:text-destructive group-hover:opacity-100"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </CardHeader>

                <CardContent className="space-y-3 pt-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                    <span className="inline-flex items-center gap-1.5 tabular-nums">
                      <Server className="h-3.5 w-3.5" />
                      {systemsList.length}{' '}
                      {systemsList.length === 1 ? 'system' : 'systems'}
                    </span>
                    <span>·</span>
                    <span className="inline-flex items-center gap-1.5 tabular-nums">
                      <Calendar className="h-3.5 w-3.5" />
                      Updated {formatShortDate(org.last_updated)}
                    </span>
                  </div>

                  {(systemsList.length > 0 ||
                    hasEdr ||
                    org.storage_configured) && (
                    <div className="flex flex-wrap gap-1.5">
                      {hasEdr && (
                        <Badge
                          variant="outline"
                          className="border-border bg-background/50 text-xs font-normal text-muted-foreground"
                        >
                          EDR
                        </Badge>
                      )}
                      {org.storage_configured && (
                        <Badge
                          variant="outline"
                          className="border-border bg-background/50 text-xs font-normal text-muted-foreground"
                        >
                          Cloud storage
                        </Badge>
                      )}
                      {systemsList.slice(0, 3).map((system) => (
                        <Badge
                          key={system.id}
                          variant="outline"
                          className="max-w-[160px] truncate border-border bg-muted/50 text-xs font-normal text-muted-foreground"
                          title={system.name}
                        >
                          {system.name}
                        </Badge>
                      ))}
                      {systemsList.length > 3 && (
                        <Badge
                          variant="outline"
                          className="border-border bg-muted/50 text-xs font-normal tabular-nums text-muted-foreground"
                        >
                          +{systemsList.length - 3} more
                        </Badge>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
