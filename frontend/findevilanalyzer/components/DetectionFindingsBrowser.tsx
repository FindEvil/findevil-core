'use client';

import * as React from 'react';
import { useSearchParams, useRouter, usePathname } from 'next/navigation';
import { Loader2, Search } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { DetectionFindingDetailPanel } from '@/components/DetectionFindingDetailPanel';
import {
  listDetectionFindings,
  type DetectionFindingSummary,
} from '@/lib/detection-api';
import { CorrelatedFindingBadge } from '@/components/detection/CorrelatedFindingBadge';
import { DetectionHostSignalsDrawer } from '@/components/detection/DetectionHostSignalsDrawer';
import {
  rawSignalsHostFromSystemFilter,
  severityBadgeVariant,
} from '@/lib/detection-findings-ui';

function formatTimestamp(ts: string | number | undefined): string {
  if (ts === undefined || ts === null || ts === '') return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toISOString().replace('T', ' ').slice(0, 19);
}

export function DetectionFindingsBrowser({ orgId }: { orgId: string }) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const deepLinkFinding = searchParams?.get('finding') ?? null;

  const [findings, setFindings] = React.useState<DetectionFindingSummary[]>([]);
  const [total, setTotal] = React.useState(0);
  const [page, setPage] = React.useState(1);
  const [pageSize] = React.useState(25);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [systemFilter, setSystemFilter] = React.useState<string>('all');
  const [severityMin, setSeverityMin] = React.useState<string>('1');
  const [titleQuery, setTitleQuery] = React.useState('');
  const [selectedFindingId, setSelectedFindingId] = React.useState<string | null>(
    deepLinkFinding
  );
  const [detailOpen, setDetailOpen] = React.useState(Boolean(deepLinkFinding));
  const [showRawSignals, setShowRawSignals] = React.useState(false);
  const [signalsDrawerOpen, setSignalsDrawerOpen] = React.useState(false);

  const routePath = pathname || `/organization/${orgId}/detections`;
  const signalsHost = rawSignalsHostFromSystemFilter(systemFilter);

  const fetchFindings = React.useCallback(async () => {
    if (!orgId) return;
    setLoading(true);
    setError(null);
    try {
      const params: Record<string, string | number> = {
        page,
        page_size: pageSize,
        sort: '-time',
        severity_id_min: severityMin,
      };
      if (systemFilter !== 'all') params.system_name = systemFilter;
      const data = await listDetectionFindings(orgId, params);
      setFindings(data.findings ?? []);
      setTotal(data.total ?? 0);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load findings');
      setFindings([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  }, [orgId, page, pageSize, systemFilter, severityMin]);

  React.useEffect(() => {
    fetchFindings();
  }, [fetchFindings]);

  React.useEffect(() => {
    if (deepLinkFinding) {
      setSelectedFindingId(deepLinkFinding);
      setDetailOpen(true);
    }
  }, [deepLinkFinding]);

  const systems = React.useMemo(() => {
    const set = new Set<string>();
    for (const f of findings) {
      if (f.system_name) set.add(f.system_name);
    }
    return Array.from(set).sort();
  }, [findings]);

  const filtered = React.useMemo(() => {
    const q = titleQuery.trim().toLowerCase();
    if (!q) return findings;
    return findings.filter(
      (f) =>
        f.rule_title?.toLowerCase().includes(q) ||
        f.rule_id?.toLowerCase().includes(q) ||
        f.computer?.toLowerCase().includes(q)
    );
  }, [findings, titleQuery]);

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  const openFinding = (id: string) => {
    setSelectedFindingId(id);
    setDetailOpen(true);
    const params = new URLSearchParams(searchParams?.toString() ?? '');
    params.set('finding', id);
    router.replace(`${routePath}?${params.toString()}`, { scroll: false });
  };

  const onShowRawSignalsChange = (checked: boolean) => {
    setShowRawSignals(checked);
    if (checked && rawSignalsHostFromSystemFilter(systemFilter)) {
      setSignalsDrawerOpen(true);
    } else {
      setSignalsDrawerOpen(false);
    }
  };

  React.useEffect(() => {
    if (showRawSignals && signalsHost) {
      setSignalsDrawerOpen(true);
    }
  }, [signalsHost, showRawSignals]);

  const onDetailOpenChange = (open: boolean) => {
    setDetailOpen(open);
    if (!open) {
      setSelectedFindingId(null);
      const params = new URLSearchParams(searchParams?.toString() ?? '');
      params.delete('finding');
      const q = params.toString();
      router.replace(q ? `${routePath}?${q}` : routePath, { scroll: false });
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold text-foreground">Detection findings</h2>
          <p className="text-sm text-muted-foreground">
            {total.toLocaleString()} finding{total === 1 ? '' : 's'} for this case
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <div className="relative w-full sm:w-56">
            <Search className="absolute left-2 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder="Filter title / rule / host…"
              value={titleQuery}
              onChange={(e) => setTitleQuery(e.target.value)}
              className="pl-8"
            />
          </div>
          <Select
            value={severityMin}
            onValueChange={(v) => {
              setPage(1);
              setSeverityMin(v);
            }}
          >
            <SelectTrigger className="w-[140px]">
              <SelectValue placeholder="Severity" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="1">All severities</SelectItem>
              <SelectItem value="3">Medium+</SelectItem>
              <SelectItem value="4">High+</SelectItem>
              <SelectItem value="5">Critical</SelectItem>
            </SelectContent>
          </Select>
          <Select
            value={systemFilter}
            onValueChange={(v) => {
              setPage(1);
              setSystemFilter(v);
            }}
          >
            <SelectTrigger className="w-[160px]">
              <SelectValue placeholder="System" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All systems</SelectItem>
              {systems.map((s) => (
                <SelectItem key={s} value={s}>
                  {s}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <div className="flex items-center gap-2 rounded-md border border-border px-3 py-2">
            <Switch
              id="show-raw-signals"
              checked={showRawSignals}
              onCheckedChange={onShowRawSignalsChange}
              data-testid="show-raw-signals-toggle"
            />
            <Label htmlFor="show-raw-signals" className="text-xs font-normal cursor-pointer">
              Show raw signals
            </Label>
          </div>
        </div>
      </div>

      {showRawSignals && !signalsHost ? (
        <p className="text-xs text-muted-foreground rounded-md border border-dashed border-border px-3 py-2">
          Select a system in the filter above to view paginated raw signals for that host. Raw
          signals are never mixed into the findings table.
        </p>
      ) : null}

      <div className="rounded-md border border-border overflow-hidden">
        {loading ? (
          <div className="flex justify-center py-16">
            <Loader2 className="h-8 w-8 animate-spin text-primary" />
          </div>
        ) : error ? (
          <div className="p-6 space-y-2">
            <p className="text-sm text-destructive">{error}</p>
            <Button variant="outline" size="sm" onClick={fetchFindings}>
              Retry
            </Button>
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center text-sm text-muted-foreground">
            No detection findings yet. Upload EVTX evidence for Sigma autorun, or sync a connected
            EDR (for example SentinelOne) to index threats and alerts here.
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[160px]">Time</TableHead>
                <TableHead className="w-[90px]">Level</TableHead>
                <TableHead>Rule</TableHead>
                <TableHead className="w-[140px]">System</TableHead>
                <TableHead className="w-[110px]">Source</TableHead>
                <TableHead className="w-[100px]">Channel</TableHead>
                <TableHead className="w-[80px]">Event</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((finding) => (
                <TableRow
                  key={finding.id}
                  className="cursor-pointer"
                  data-state={selectedFindingId === finding.id ? 'selected' : undefined}
                  onClick={() => openFinding(finding.id)}
                >
                  <TableCell className="font-mono text-xs whitespace-nowrap">
                    {formatTimestamp(finding.time)}
                  </TableCell>
                  <TableCell>
                    <Badge variant={severityBadgeVariant(finding.level)} className="capitalize">
                      {finding.level}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    {/* Vendor titles render as text children (escaped); never HTML. */}
                    <div className="flex items-center gap-1.5 min-w-0">
                      <CorrelatedFindingBadge finding={finding} className="hidden sm:inline-flex" />
                      <div className="font-medium text-sm line-clamp-1 min-w-0 flex-1">
                        {finding.rule_title}
                      </div>
                    </div>
                    {finding.computer ? (
                      <div className="text-xs text-muted-foreground line-clamp-1">
                        {finding.computer}
                      </div>
                    ) : null}
                  </TableCell>
                  <TableCell className="text-sm">
                    {finding.system_name || '—'}
                    {finding.engine === 'sentinelone' && finding.system_linked === false ? (
                      <div className="text-xs text-muted-foreground">Unlinked</div>
                    ) : null}
                  </TableCell>
                  <TableCell className="text-sm">
                    {finding.product_name || finding.engine || '—'}
                  </TableCell>
                  <TableCell className="text-sm">{finding.channel || '—'}</TableCell>
                  <TableCell className="font-mono text-xs">{finding.event_id || '—'}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </div>

      {total > pageSize && (
        <div className="flex items-center justify-between">
          <p className="text-xs text-muted-foreground">
            Page {page} of {totalPages}
          </p>
          <div className="flex gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={page <= 1 || loading}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              Previous
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={page >= totalPages || loading}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              Next
            </Button>
          </div>
        </div>
      )}

      <DetectionFindingDetailPanel
        orgId={orgId}
        findingId={selectedFindingId}
        open={detailOpen}
        onOpenChange={onDetailOpenChange}
      />

      {signalsHost ? (
        <DetectionHostSignalsDrawer
          orgId={orgId}
          systemName={signalsHost}
          open={showRawSignals && signalsDrawerOpen}
          onOpenChange={(open) => {
            setSignalsDrawerOpen(open);
            if (!open) setShowRawSignals(false);
          }}
        />
      ) : null}
    </div>
  );
}
