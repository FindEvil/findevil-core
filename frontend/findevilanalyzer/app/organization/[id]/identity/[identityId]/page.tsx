'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useParams, useRouter, useSearchParams } from 'next/navigation';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  ArrowLeft,
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  KeyRound,
  Loader2,
  Monitor,
  Network,
  Server,
  Shield,
  Users,
} from 'lucide-react';
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@/components/ui/tabs';
import {
  ToggleGroup,
  ToggleGroupItem,
} from '@/components/ui/toggle-group';
import {
  type ActivityCategory,
  type OrganizationIdentity,
  type ReconstructedSession,
  type GroupObservation,
  type PrivilegeObservation,
  type RdpDestinationObservation,
  classifyActivityHit,
  compactSystemLabel,
  formatArtifactSourceLabel,
  formatTimestamp,
  parseDomainUser,
  isMachineIdentity,
  formatAccountType,
  eventSummary,
  artifactTypeFromHit,
  EMPTY_REASON_GROUPS_FALLBACK,
  EMPTY_REASON_PRIVILEGES_FALLBACK,
  EMPTY_REASON_RDP_FALLBACK,
} from '@/lib/identity';
import { getArtifactInfo } from '@/lib/artifacts';
import { AskAssistantButton } from '@/forensics-ai/components/investigation-assistant/AskAssistantButton';
import { IdentityEventDetails } from '@/components/IdentityEventDetails';
import {
  SessionTimelinePanel,
  type SessionTimelineTarget,
} from '@/components/SessionTimelinePanel';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { useOrganizationDetailContext } from '@/contexts/OrganizationDetailContext';
import { apiFetch } from '@/lib/api-client';
import { cn } from '@/lib/utils';

export default function IdentityDetailPage() {
  const params = useParams();
  const router = useRouter();
  const searchParams = useSearchParams();
  const orgId = typeof params?.id === 'string' ? params.id : '';
  const identityIdParam =
    typeof params?.identityId === 'string' ? params.identityId : '';
  const identityId = Number.parseInt(identityIdParam, 10);
  const initialTab = (() => {
    const t = searchParams.get('tab');
    return t === 'sessions' || t === 'access' || t === 'activity' ? t : 'activity';
  })();

  const { organization: org } = useOrganizationDetailContext();
  const [identity, setIdentity] = useState<OrganizationIdentity | null>(null);
  const [sessions, setSessions] = useState<ReconstructedSession[]>([]);
  const [groups, setGroups] = useState<GroupObservation[]>([]);
  const [privileges, setPrivileges] = useState<PrivilegeObservation[]>([]);
  const [rdpDestinations, setRdpDestinations] = useState<RdpDestinationObservation[]>(
    []
  );
  const [groupsEmptyReason, setGroupsEmptyReason] = useState<string | null>(null);
  const [privilegesEmptyReason, setPrivilegesEmptyReason] = useState<string | null>(
    null
  );
  const [rdpEmptyReason, setRdpEmptyReason] = useState<string | null>(null);
  const [activityHits, setActivityHits] = useState<Record<string, unknown>[]>([]);
  const [activityTotal, setActivityTotal] = useState(0);
  const [activityLimit, setActivityLimit] = useState(100);
  const [activityCategory, setActivityCategory] = useState<ActivityCategory>('all');
  const [activeTab, setActiveTab] = useState<'activity' | 'sessions' | 'access'>(
    initialTab
  );
  const [sidCopied, setSidCopied] = useState(false);
  const [loading, setLoading] = useState(true);
  const [sessionsLoading, setSessionsLoading] = useState(true);
  const [sessionsError, setSessionsError] = useState<string | null>(null);
  const [groupsLoading, setGroupsLoading] = useState(true);
  const [groupsError, setGroupsError] = useState<string | null>(null);
  const [privilegesLoading, setPrivilegesLoading] = useState(true);
  const [privilegesError, setPrivilegesError] = useState<string | null>(null);
  const [rdpLoading, setRdpLoading] = useState(true);
  const [rdpError, setRdpError] = useState<string | null>(null);
  const [activityLoading, setActivityLoading] = useState(true);
  const [activityError, setActivityError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);
  const requestGenRef = React.useRef(0);
  const [sessionTarget, setSessionTarget] = useState<SessionTimelineTarget | null>(
    null
  );
  const [sessionPanelOpen, setSessionPanelOpen] = useState(false);

  const systemNameToDisplay = useMemo(() => {
    const map = new Map<string, string>();
    (org?.systems ?? []).forEach((s) => {
      const display = s.system_info_extracted && s.hostname ? s.hostname : s.name;
      map.set(s.name, compactSystemLabel(display));
    });
    return map;
  }, [org?.systems]);

  const openSessionPanel = useCallback(
    (systemName: string, logonId: string) => {
      if (!systemName || !logonId) return;
      const fullName = identity?.display_name || identity?.username || '';
      const parsed = parseDomainUser(fullName);
      setSessionTarget({
        systemName,
        logonId,
        systemDisplayName: systemNameToDisplay.get(systemName) ?? systemName,
        identityDisplayName: parsed.displayName || fullName || null,
        identityDomain: parsed.domain,
        identitySid: identity?.sid || null,
      });
      setSessionPanelOpen(true);
    },
    [systemNameToDisplay, identity?.display_name, identity?.username, identity?.sid]
  );
  const loadIdentity = useCallback(async () => {
    if (!orgId || !Number.isFinite(identityId)) {
      setNotFound(true);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const identityRes = await apiFetch(
        `/api/organizations/${orgId}/identities/${identityId}/`
      );
      if (identityRes.status === 404) {
        setNotFound(true);
        setIdentity(null);
        return;
      }
      if (!identityRes.ok) throw new Error('Failed to fetch identity');
      setIdentity(await identityRes.json());
      setNotFound(false);
    } catch (e) {
      console.error(e);
      setNotFound(true);
      setIdentity(null);
    } finally {
      setLoading(false);
    }
  }, [orgId, identityId]);

  const loadSessions = useCallback(async () => {
    if (!orgId || !Number.isFinite(identityId)) {
      setSessionsLoading(false);
      return;
    }
    const gen = requestGenRef.current;
    setSessionsLoading(true);
    setSessionsError(null);
    try {
      const res = await apiFetch(
        `/api/organizations/${orgId}/identities/${identityId}/sessions/`
      );
      if (gen !== requestGenRef.current) return;
      if (!res.ok) throw new Error(`Failed to load sessions (${res.status})`);
      const data = await res.json();
      if (gen !== requestGenRef.current) return;
      setSessions(Array.isArray(data.results) ? data.results : []);
    } catch (e) {
      if (gen !== requestGenRef.current) return;
      setSessionsError(
        e instanceof Error ? e.message : 'Failed to reconstruct sessions'
      );
    } finally {
      if (gen === requestGenRef.current) setSessionsLoading(false);
    }
  }, [orgId, identityId]);

  const loadGroups = useCallback(async () => {
    if (!orgId || !Number.isFinite(identityId)) {
      setGroupsLoading(false);
      return;
    }
    const gen = requestGenRef.current;
    setGroupsLoading(true);
    setGroupsError(null);
    try {
      const res = await apiFetch(
        `/api/organizations/${orgId}/identities/${identityId}/groups/`
      );
      if (gen !== requestGenRef.current) return;
      if (!res.ok) throw new Error(`Failed to load groups (${res.status})`);
      const data = await res.json();
      if (gen !== requestGenRef.current) return;
      const list = Array.isArray(data.results) ? data.results : [];
      setGroups(list);
      setGroupsEmptyReason(
        data.empty_reason || (list.length ? null : EMPTY_REASON_GROUPS_FALLBACK)
      );
    } catch (e) {
      if (gen !== requestGenRef.current) return;
      setGroupsError(e instanceof Error ? e.message : 'Failed to load groups');
    } finally {
      if (gen === requestGenRef.current) setGroupsLoading(false);
    }
  }, [orgId, identityId]);

  const loadPrivileges = useCallback(async () => {
    if (!orgId || !Number.isFinite(identityId)) {
      setPrivilegesLoading(false);
      return;
    }
    const gen = requestGenRef.current;
    setPrivilegesLoading(true);
    setPrivilegesError(null);
    try {
      const res = await apiFetch(
        `/api/organizations/${orgId}/identities/${identityId}/privileges/`
      );
      if (gen !== requestGenRef.current) return;
      if (!res.ok) throw new Error(`Failed to load privileges (${res.status})`);
      const data = await res.json();
      if (gen !== requestGenRef.current) return;
      const list = Array.isArray(data.results) ? data.results : [];
      setPrivileges(list);
      setPrivilegesEmptyReason(
        data.empty_reason ||
          (list.length ? null : EMPTY_REASON_PRIVILEGES_FALLBACK)
      );
    } catch (e) {
      if (gen !== requestGenRef.current) return;
      setPrivilegesError(
        e instanceof Error ? e.message : 'Failed to load privileges'
      );
    } finally {
      if (gen === requestGenRef.current) setPrivilegesLoading(false);
    }
  }, [orgId, identityId]);

  const loadRdp = useCallback(async () => {
    if (!orgId || !Number.isFinite(identityId)) {
      setRdpLoading(false);
      return;
    }
    const gen = requestGenRef.current;
    setRdpLoading(true);
    setRdpError(null);
    try {
      const res = await apiFetch(
        `/api/organizations/${orgId}/identities/${identityId}/rdp/`
      );
      if (gen !== requestGenRef.current) return;
      if (!res.ok) throw new Error(`Failed to load RDP destinations (${res.status})`);
      const data = await res.json();
      if (gen !== requestGenRef.current) return;
      const list = Array.isArray(data.results) ? data.results : [];
      setRdpDestinations(list);
      setRdpEmptyReason(
        data.empty_reason || (list.length ? null : EMPTY_REASON_RDP_FALLBACK)
      );
    } catch (e) {
      if (gen !== requestGenRef.current) return;
      setRdpError(
        e instanceof Error ? e.message : 'Failed to load RDP destinations'
      );
    } finally {
      if (gen === requestGenRef.current) setRdpLoading(false);
    }
  }, [orgId, identityId]);

  const loadActivity = useCallback(
    async (limit = 100) => {
      if (!orgId || !Number.isFinite(identityId)) {
        setActivityLoading(false);
        return;
      }
      const gen = requestGenRef.current;
      setActivityLoading(true);
      setActivityError(null);
      try {
        const res = await apiFetch(
          `/api/organizations/${orgId}/identities/${identityId}/activity/?size=${limit}`
        );
        if (gen !== requestGenRef.current) return;
        if (!res.ok) throw new Error(`Failed to load activity (${res.status})`);
        const data = await res.json();
        if (gen !== requestGenRef.current) return;
        setActivityHits(data.hits ?? []);
        setActivityTotal(data.total ?? 0);
        setActivityLimit(limit);
      } catch (e) {
        if (gen !== requestGenRef.current) return;
        setActivityError(
          e instanceof Error ? e.message : 'Failed to load activity'
        );
      } finally {
        if (gen === requestGenRef.current) setActivityLoading(false);
      }
    },
    [orgId, identityId]
  );

  useEffect(() => {
    requestGenRef.current += 1;
    void loadIdentity();
    return () => {
      requestGenRef.current += 1;
    };
  }, [loadIdentity]);

  useEffect(() => {
    if (!identity) return;
    void loadGroups();
    void loadPrivileges();
    void loadRdp();
    void loadSessions();
    void loadActivity();
  }, [
    identity,
    loadGroups,
    loadPrivileges,
    loadRdp,
    loadSessions,
    loadActivity,
  ]);

  const activityCounts = useMemo(() => {
    const counts: Record<ActivityCategory, number> = {
      all: activityHits.length,
      logins: 0,
      credentials: 0,
      powershell: 0,
      other: 0,
    };
    for (const hit of activityHits) {
      counts[classifyActivityHit(hit)] += 1;
    }
    return counts;
  }, [activityHits]);

  const displayedActivityHits = useMemo(() => {
    if (activityCategory === 'all') return activityHits;
    return activityHits.filter((hit) => classifyActivityHit(hit) === activityCategory);
  }, [activityHits, activityCategory]);

  if (!identityIdParam || !Number.isFinite(identityId)) {
    return (
      <div className="container mx-auto p-6">
        <p className="text-muted-foreground">Invalid identity.</p>
        <Button
          variant="outline"
          className="mt-4"
          onClick={() => router.push(`/organization/${orgId}/identities`)}
        >
          Back to Identity
        </Button>
      </div>
    );
  }

  if (loading) {
    return (
      <div className="flex justify-center py-12">
        <Loader2 className="h-8 w-8 animate-spin text-primary" />
      </div>
    );
  }

  if (notFound || !identity) {
    return (
      <div className="container mx-auto p-6 space-y-4">
        <p className="text-muted-foreground">Identity not found in this organization.</p>
        <Button
          variant="outline"
          onClick={() => router.push(`/organization/${orgId}/identities`)}
        >
          <ArrowLeft className="h-4 w-4 mr-2" />
          Back to Identity
        </Button>
      </div>
    );
  }

  const identityLabel =
    identity.display_name ||
    identity.username ||
    `Identity #${identityId}`;
  const parsedIdentity = parseDomainUser(identity.display_name);
  const distinctVariants = (identity.username_variants ?? []).filter((v) => {
    const low = v.trim().toLowerCase();
    return (
      low !== (identity.display_name || '').trim().toLowerCase() &&
      low !== parsedIdentity.displayName.trim().toLowerCase()
    );
  });
  const sourceLabels = Array.from(
    new Set((identity.artifact_sources ?? []).map(formatArtifactSourceLabel))
  );
  const accessCount = groups.length + privileges.length + rdpDestinations.length;
  const accessLoading = groupsLoading || privilegesLoading || rdpLoading;

  const copySid = async (sid: string) => {
    try {
      await navigator.clipboard.writeText(sid);
      setSidCopied(true);
      window.setTimeout(() => setSidCopied(false), 1600);
    } catch {
      // Clipboard may be unavailable outside HTTPS.
    }
  };

  return (
    <TooltipProvider>
      <div className="space-y-5 py-2">
        <div className="flex flex-wrap items-center gap-3">
          <Button
            variant="outline"
            size="sm"
            onClick={() => router.push(`/organization/${orgId}/identities`)}
            className="flex items-center gap-2"
          >
            <ArrowLeft className="h-4 w-4" />
            Back to Identities
          </Button>
          {org && (
            <span className="text-sm text-muted-foreground">
              {org.name} → Identities → {parsedIdentity.displayName}
            </span>
          )}
          <AskAssistantButton
            className="ml-auto"
            label="Ask about identity"
            selection={{
              module: 'identities',
              identityIds: [identityId],
              attachments: [
                {
                  kind: 'identity',
                  id: String(identityId),
                  label: identityLabel,
                  subtitle: 'Identity',
                },
              ],
            }}
          />
        </div>

        {/* Overview */}
        <Card className="bg-card border-border">
          <CardHeader className="pb-3">
            <CardTitle className="text-foreground text-xl flex items-center gap-2 flex-wrap">
              <span>{parsedIdentity.displayName}</span>
              {parsedIdentity.domain && (
                <span className="text-sm font-normal text-muted-foreground font-mono">
                  {identity.display_name}
                </span>
              )}
              <Badge
                variant="outline"
                className="text-xs font-normal border-border bg-muted/40 text-foreground/85"
              >
                {formatAccountType(identity.account_type)}
              </Badge>
              {isMachineIdentity(identity) && identity.account_type !== 'machine' && (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Badge
                      variant="outline"
                      className="text-xs font-normal border-border bg-muted/50 text-foreground/85"
                    >
                      <Server className="h-3 w-3 mr-1" />
                      Machine Account
                    </Badge>
                  </TooltipTrigger>
                  <TooltipContent side="top">
                    Computer account; not a human user.
                  </TooltipContent>
                </Tooltip>
              )}
              {identity.high_privilege && (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Badge variant="destructive" className="text-xs font-normal">
                      <Shield className="h-3 w-3 mr-1" />
                      High privilege observed
                    </Badge>
                  </TooltipTrigger>
                  <TooltipContent side="top">
                    Sensitive Se* privileges were observed in evidence — not live directory
                    state.
                  </TooltipContent>
                </Tooltip>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
            <div className="sm:col-span-2">
              <div className="text-xs text-muted-foreground">SID</div>
              <div className="mt-0.5 flex items-center gap-1.5">
                <span className="text-foreground font-mono text-xs break-all">
                  {identity.sid?.trim() ? identity.sid : '—'}
                </span>
                {identity.sid?.trim() && (
                  <button
                    type="button"
                    aria-label="Copy SID"
                    onClick={() => void copySid(identity.sid!.trim())}
                    className="rounded p-1 text-muted-foreground hover:text-foreground hover:bg-muted transition-colors shrink-0"
                  >
                    {sidCopied ? (
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                )}
              </div>
            </div>
            <div>
              <div className="text-xs text-muted-foreground">First seen in evidence</div>
              <div className="mt-0.5 text-foreground tabular-nums">
                {formatTimestamp(identity.first_seen)}
              </div>
            </div>
            <div>
              <div className="text-xs text-muted-foreground">Last seen in evidence</div>
              <div className="mt-0.5 text-foreground tabular-nums">
                {formatTimestamp(identity.last_seen)}
              </div>
            </div>
            <div className="sm:col-span-2 lg:col-span-4">
              <div className="text-xs text-muted-foreground mb-1.5">
                Systems ({identity.system_names?.length ?? 0})
              </div>
              {(identity.system_names?.length ?? 0) === 0 ? (
                <span className="text-foreground">—</span>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {identity.system_names.map((raw) => {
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
              )}
            </div>
            {distinctVariants.length > 0 && (
              <div className="sm:col-span-2">
                <div className="text-xs text-muted-foreground">Other name variants</div>
                <div className="mt-0.5 text-foreground font-mono text-xs break-words">
                  {distinctVariants.join(', ')}
                </div>
              </div>
            )}
            <div className={distinctVariants.length > 0 ? 'sm:col-span-2' : 'sm:col-span-2 lg:col-span-4'}>
              <div className="text-xs text-muted-foreground mb-1">Artifact sources</div>
              <span className="inline-flex flex-wrap gap-1.5">
                {sourceLabels.length === 0 ? (
                  <span className="text-foreground">—</span>
                ) : (
                  sourceLabels.map((label) => (
                    <Badge key={label} variant="outline" className="text-xs font-normal">
                      {label}
                    </Badge>
                  ))
                )}
              </span>
            </div>
            {(identity.profile_paths?.length ?? 0) > 0 && (
              <div className="sm:col-span-2 lg:col-span-4">
                <div className="text-xs text-muted-foreground">Profile paths</div>
                <div className="mt-0.5 text-foreground font-mono text-xs break-all">
                  {identity.profile_paths!.join(', ')}
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        <Tabs
          value={activeTab}
          onValueChange={(v) => {
            if (v === 'activity' || v === 'sessions' || v === 'access') {
              setActiveTab(v);
              const url = new URL(window.location.href);
              url.searchParams.set('tab', v);
              window.history.replaceState(null, '', url.toString());
            }
          }}
          className="space-y-4"
        >
          <TabsList className="bg-muted/40 border border-border h-10 p-1">
            <TabsTrigger value="activity" className="gap-1.5 text-xs sm:text-sm">
              <Clock className="h-3.5 w-3.5" />
              Activity
              <span className="text-xs text-muted-foreground tabular-nums">
                ({activityLoading ? '…' : activityTotal.toLocaleString()})
              </span>
            </TabsTrigger>
            <TabsTrigger value="sessions" className="gap-1.5 text-xs sm:text-sm">
              <Monitor className="h-3.5 w-3.5" />
              Sessions
              <span className="text-xs text-muted-foreground tabular-nums">
                ({sessionsLoading ? '…' : sessions.length})
              </span>
            </TabsTrigger>
            <TabsTrigger value="access" className="gap-1.5 text-xs sm:text-sm">
              <Shield className="h-3.5 w-3.5" />
              Access &amp; Remote
              <span className="text-xs text-muted-foreground tabular-nums">
                ({accessLoading ? '…' : accessCount})
              </span>
            </TabsTrigger>
          </TabsList>

          {/* Activity Tab (default, immediately above the fold) */}
          <TabsContent value="activity" className="mt-0">
            <Card className="bg-card border-border flex flex-col min-w-0">
              <CardHeader className="pb-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <CardTitle className="text-foreground text-lg flex items-center gap-2">
                      <Clock className="h-5 w-5 shrink-0" />
                      Activity timeline
                    </CardTitle>
                    <p className="mt-0.5 text-xs text-muted-foreground tabular-nums">
                      {activityTotal.toLocaleString()} event{activityTotal !== 1 ? 's' : ''} in
                      evidence (loaded {activityHits.length}) — click any row to inspect details
                    </p>
                  </div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <ToggleGroup
                      type="single"
                      value={activityCategory}
                      onValueChange={(v) => {
                        if (
                          v === 'all' ||
                          v === 'logins' ||
                          v === 'credentials' ||
                          v === 'powershell' ||
                          v === 'other'
                        ) {
                          setActivityCategory(v);
                        }
                      }}
                      className="rounded-md border border-border bg-muted/30 p-0.5 flex-wrap"
                    >
                      <ToggleGroupItem
                        value="all"
                        className="h-7 px-2.5 text-xs data-[state=on]:bg-background data-[state=on]:text-foreground"
                      >
                        All ({activityCounts.all})
                      </ToggleGroupItem>
                      <ToggleGroupItem
                        value="logins"
                        className="h-7 px-2.5 text-xs data-[state=on]:bg-background data-[state=on]:text-foreground"
                      >
                        Logins ({activityCounts.logins})
                      </ToggleGroupItem>
                      {(activityCounts.credentials > 0 || activityCategory === 'credentials') && (
                        <ToggleGroupItem
                          value="credentials"
                          className="h-7 px-2.5 text-xs data-[state=on]:bg-background data-[state=on]:text-foreground"
                        >
                          Credentials &amp; Audit ({activityCounts.credentials})
                        </ToggleGroupItem>
                      )}
                      {(activityCounts.powershell > 0 || activityCategory === 'powershell') && (
                        <ToggleGroupItem
                          value="powershell"
                          className="h-7 px-2.5 text-xs data-[state=on]:bg-background data-[state=on]:text-foreground"
                        >
                          PowerShell ({activityCounts.powershell})
                        </ToggleGroupItem>
                      )}
                      {(activityCounts.other > 0 || activityCategory === 'other') && (
                        <ToggleGroupItem
                          value="other"
                          className="h-7 px-2.5 text-xs data-[state=on]:bg-background data-[state=on]:text-foreground"
                        >
                          Other ({activityCounts.other})
                        </ToggleGroupItem>
                      )}
                    </ToggleGroup>
                    {activityTotal > activityHits.length && activityLimit < 500 && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7 text-xs"
                        disabled={activityLoading}
                        onClick={() => void loadActivity(500)}
                      >
                        Load up to 500
                      </Button>
                    )}
                  </div>
                </div>
              </CardHeader>
              <CardContent className="flex-1 min-h-0 flex flex-col pt-0">
                {activityLoading ? (
                  <SectionStatus loading label="Loading activity timeline…" />
                ) : activityError ? (
                  <SectionStatus
                    error={activityError}
                    onRetry={() => void loadActivity(activityLimit)}
                  />
                ) : displayedActivityHits.length === 0 ? (
                  <p className="text-muted-foreground text-sm py-4">
                    {activityCategory === 'logins'
                      ? 'No direct logon/logoff or UAL events found in the loaded slice. Try “Load up to 500” or switch to Credentials & Audit.'
                      : activityCategory === 'all'
                        ? 'No activity records found in evidence for this identity.'
                        : 'No matching events in this category for the loaded slice.'}
                  </p>
                ) : (
                  <div className="max-h-[620px] overflow-auto rounded-md border border-border">
                    <ActivityTable
                      hits={displayedActivityHits}
                      systemNameToDisplay={systemNameToDisplay}
                    />
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* Sessions Tab */}
          <TabsContent value="sessions" className="mt-0">
            <Card className="bg-card border-border flex flex-col min-w-0">
              <CardHeader className="pb-2">
                <CardTitle className="text-foreground text-lg flex items-center gap-2">
                  <Monitor className="h-5 w-5 shrink-0" />
                  Sessions
                  {sessions.length > 0 && (
                    <span className="text-muted-foreground font-normal text-sm">
                      ({sessions.length})
                    </span>
                  )}
                </CardTitle>
                <p className="text-xs text-muted-foreground">
                  Click any session row to inspect chronological events for that Logon ID.
                </p>
              </CardHeader>
              <CardContent className="flex-1 min-h-0 min-w-0 flex flex-col pt-0">
                {sessionsLoading ? (
                  <SectionStatus
                    loading
                    label="Reconstructing logon sessions…"
                  />
                ) : sessionsError ? (
                  <SectionStatus
                    error={sessionsError}
                    onRetry={() => void loadSessions()}
                  />
                ) : sessions.length === 0 ? (
                  <p className="text-muted-foreground text-sm py-4">
                    No LogonId sessions found in evidence for this identity.
                  </p>
                ) : (
                  <div className="max-h-[540px] overflow-auto rounded-md border border-border">
                    <table className="w-full text-sm">
                      <thead className="sticky top-0 bg-card z-10">
                        <tr className="border-b border-border">
                          <th className="text-left py-2 px-3 text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            Time window
                          </th>
                          <th className="text-left py-2 px-3 text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            System
                          </th>
                          <th className="text-left py-2 px-3 text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            Logon ID
                          </th>
                          <th className="text-right py-2 px-3 text-xs font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap">
                            Actions
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {sessions.map((s, i) => {
                          const fullSys =
                            systemNameToDisplay.get(s.system_name ?? '') ??
                            s.system_name ??
                            '—';
                          return (
                            <tr
                              key={`${s.system_name}-${s.logon_id}-${i}`}
                              className="border-b border-border/50 last:border-b-0 hover:bg-muted/30 cursor-pointer"
                              onClick={() =>
                                openSessionPanel(s.system_name, s.logon_id)
                              }
                              onKeyDown={(e) => {
                                if (e.key === 'Enter' || e.key === ' ') {
                                  e.preventDefault();
                                  openSessionPanel(s.system_name, s.logon_id);
                                }
                              }}
                              tabIndex={0}
                              role="button"
                              title={s.notes || s.search_query || 'View session timeline'}
                            >
                              <td className="py-2 px-3 text-xs text-muted-foreground whitespace-nowrap tabular-nums">
                                <span>{formatTimestamp(s.first_seen ?? null)}</span>
                                {s.last_seen && s.last_seen !== s.first_seen ? (
                                  <span className="ml-1.5 opacity-80">
                                    → {formatTimestamp(s.last_seen)}
                                  </span>
                                ) : null}
                              </td>
                              <td
                                className="py-2 px-3 text-xs text-foreground whitespace-nowrap"
                                title={fullSys}
                              >
                                {compactSystemLabel(fullSys)}
                              </td>
                              <td className="py-2 px-3 font-mono text-xs text-sky-400 whitespace-nowrap">
                                {s.logon_id || '—'}
                              </td>
                              <td className="py-2 px-3 text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                                {s.event_count.toLocaleString()}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* Access & Remote Tab — populated cards first, compact notices for empty sections */}
          <TabsContent value="access" className="mt-0 space-y-4">
            {/* Privileges — CON-ID-001 */}
            {privilegesLoading || privilegesError || privileges.length > 0 ? (
              <Card className="bg-card border-border flex flex-col min-w-0">
                <CardHeader className="pb-2">
                  <CardTitle className="text-foreground text-lg flex items-center gap-2">
                    <KeyRound className="h-5 w-5 shrink-0" />
                    Privileges
                    {privileges.length > 0 && (
                      <span className="text-muted-foreground font-normal text-sm">
                        ({privileges.length})
                      </span>
                    )}
                  </CardTitle>
                  <p className="text-sm text-muted-foreground">
                    Evidence-observed Se* privileges (typically Event ID 4672) — not a live
                    privilege inventory.
                  </p>
                </CardHeader>
                <CardContent className="flex-1 min-h-0 flex flex-col pt-0">
                  {privilegesLoading ? (
                    <SectionStatus loading label="Loading observed privileges…" />
                  ) : privilegesError ? (
                    <SectionStatus
                      error={privilegesError}
                      onRetry={() => void loadPrivileges()}
                    />
                  ) : (
                    <div className="max-h-[340px] overflow-auto rounded-md border border-border">
                      <table className="w-full">
                        <thead className="sticky top-0 bg-card z-10">
                          <tr className="border-b border-border">
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              Privilege
                            </th>
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              Logon ID
                            </th>
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              Last seen
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {privileges.map((p, i) => (
                            <tr
                              key={`${p.name}-${p.logon_id ?? ''}-${i}`}
                              className="border-b border-border/50 hover:bg-muted/30"
                            >
                              <td className="py-2 px-3 text-sm font-mono text-foreground text-xs">
                                {p.name}
                              </td>
                              <td className="py-2 px-3 text-sm font-mono text-xs text-muted-foreground">
                                {p.logon_id ? (
                                  <button
                                    type="button"
                                    className="underline-offset-2 hover:underline text-sky-400 hover:text-sky-300 font-mono text-xs"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      const host =
                                        identity?.system_names?.length === 1
                                          ? identity.system_names[0]
                                          : sessions.find((s) => s.logon_id === p.logon_id)
                                              ?.system_name ||
                                            identity?.system_names?.[0];
                                      if (!host || !p.logon_id) return;
                                      const matched = sessions.find(
                                        (s) =>
                                          s.logon_id === p.logon_id &&
                                          s.system_name === host
                                      );
                                      if (matched) {
                                        openSessionPanel(host, p.logon_id);
                                        return;
                                      }
                                      router.push(
                                        `/organization/${orgId}/search?index=evtx&q=${encodeURIComponent(
                                          p.logon_id
                                        )}&df=${encodeURIComponent(
                                          JSON.stringify([
                                            { f: 'system_name', op: 'eq', v: host },
                                          ])
                                        )}`
                                      );
                                    }}
                                  >
                                    {p.logon_id}
                                  </button>
                                ) : (
                                  '—'
                                )}
                              </td>
                              <td className="py-2 px-3 text-sm text-muted-foreground whitespace-nowrap">
                                {formatTimestamp(p.last_seen ?? null)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </CardContent>
              </Card>
            ) : (
              <CompactEmptySection
                icon={<KeyRound className="h-4 w-4 shrink-0 text-muted-foreground" />}
                title="Privileges (0)"
                reason={privilegesEmptyReason || EMPTY_REASON_PRIVILEGES_FALLBACK}
              />
            )}

            {/* Groups & memberships — CON-ID-001 */}
            {groupsLoading || groupsError || groups.length > 0 ? (
              <Card className="bg-card border-border flex flex-col min-w-0">
                <CardHeader className="pb-2">
                  <CardTitle className="text-foreground text-lg flex items-center gap-2">
                    <Users className="h-5 w-5 shrink-0" />
                    Groups &amp; memberships
                    {groups.length > 0 && (
                      <span className="text-muted-foreground font-normal text-sm">
                        ({groups.length})
                      </span>
                    )}
                  </CardTitle>
                  <p className="text-sm text-muted-foreground">
                    Evidence-observed group memberships — not current live AD/Entra directory
                    state.
                  </p>
                </CardHeader>
                <CardContent className="flex-1 min-h-0 flex flex-col pt-0">
                  {groupsLoading ? (
                    <SectionStatus loading label="Loading group memberships…" />
                  ) : groupsError ? (
                    <SectionStatus
                      error={groupsError}
                      onRetry={() => void loadGroups()}
                    />
                  ) : (
                    <div className="max-h-[340px] overflow-auto rounded-md border border-border">
                      <table className="w-full">
                        <thead className="sticky top-0 bg-card z-10">
                          <tr className="border-b border-border">
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              Group
                            </th>
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              Source
                            </th>
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              Last seen
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {groups.map((g, i) => (
                            <tr
                              key={`${g.name}-${g.source}-${i}`}
                              className="border-b border-border/50 hover:bg-muted/30"
                            >
                              <td className="py-2 px-3 text-sm text-foreground">
                                {g.name}
                                {g.sid ? (
                                  <span className="block text-xs font-mono text-muted-foreground">
                                    {g.sid}
                                  </span>
                                ) : null}
                              </td>
                              <td className="py-2 px-3">
                                <Badge variant="outline" className="text-xs font-normal">
                                  {g.source}
                                </Badge>
                              </td>
                              <td className="py-2 px-3 text-sm text-muted-foreground whitespace-nowrap">
                                {formatTimestamp(g.last_seen ?? null)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </CardContent>
              </Card>
            ) : (
              <CompactEmptySection
                icon={<Users className="h-4 w-4 shrink-0 text-muted-foreground" />}
                title="Groups & memberships (0)"
                reason={groupsEmptyReason || EMPTY_REASON_GROUPS_FALLBACK}
              />
            )}

            {/* Remote access */}
            {rdpLoading || rdpError || rdpDestinations.length > 0 ? (
              <Card className="bg-card border-border flex flex-col min-w-0">
                <CardHeader className="pb-2">
                  <CardTitle className="text-foreground text-lg flex items-center gap-2">
                    <Network className="h-5 w-5 shrink-0" />
                    Remote access
                    {rdpDestinations.length > 0 && (
                      <span className="text-muted-foreground font-normal text-sm">
                        ({rdpDestinations.length})
                      </span>
                    )}
                  </CardTitle>
                  <p className="text-sm text-muted-foreground">
                    Outbound Terminal Server Client destinations from NTUSER evidence
                  </p>
                </CardHeader>
                <CardContent className="flex-1 min-h-0 flex flex-col pt-0">
                  {rdpLoading ? (
                    <SectionStatus
                      loading
                      label="Loading remote access destinations…"
                    />
                  ) : rdpError ? (
                    <SectionStatus
                      error={rdpError}
                      onRetry={() => void loadRdp()}
                    />
                  ) : (
                    <div className="max-h-[340px] overflow-auto rounded-md border border-border">
                      <table className="w-full">
                        <thead className="sticky top-0 bg-card z-10">
                          <tr className="border-b border-border">
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              Host
                            </th>
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              Username hint
                            </th>
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              System
                            </th>
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              Last write
                            </th>
                            <th className="text-left py-2 px-3 text-sm font-medium text-muted-foreground whitespace-nowrap">
                              MRU
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {rdpDestinations.map((d, i) => (
                            <tr
                              key={`${d.host}-${d.mru_index ?? ''}-${i}`}
                              className="border-b border-border/50 hover:bg-muted/30"
                            >
                              <td className="py-2 px-3 text-sm font-medium text-foreground">
                                {d.host}
                              </td>
                              <td className="py-2 px-3 text-sm font-mono text-xs">
                                {d.username_hint || '—'}
                              </td>
                              <td
                                className="py-2 px-3 text-sm text-muted-foreground whitespace-nowrap"
                                title={d.system_name ?? undefined}
                              >
                                {systemNameToDisplay.get(d.system_name ?? '') ??
                                  (d.system_name
                                    ? compactSystemLabel(d.system_name)
                                    : '—')}
                              </td>
                              <td className="py-2 px-3 text-sm text-muted-foreground whitespace-nowrap">
                                {formatTimestamp(d.last_write ?? null)}
                              </td>
                              <td className="py-2 px-3 text-sm text-muted-foreground">
                                {d.mru_index != null ? d.mru_index : '—'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </CardContent>
              </Card>
            ) : (
              <CompactEmptySection
                icon={<Network className="h-4 w-4 shrink-0 text-muted-foreground" />}
                title="Remote access / RDP (0)"
                reason={rdpEmptyReason || EMPTY_REASON_RDP_FALLBACK}
              />
            )}
          </TabsContent>
        </Tabs>
      </div>
      <SessionTimelinePanel
        orgId={orgId}
        target={sessionTarget}
        open={sessionPanelOpen}
        onOpenChange={(open) => {
          setSessionPanelOpen(open);
          if (!open) setSessionTarget(null);
        }}
      />
    </TooltipProvider>
  );
}

function SectionStatus({
  loading,
  label,
  error,
  onRetry,
}: {
  loading?: boolean;
  label?: string;
  error?: string | null;
  onRetry?: () => void;
}) {
  if (loading) {
    return (
      <div className="flex flex-1 items-center justify-center gap-2 py-8 text-sm text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin text-primary" />
        <span>{label || 'Loading…'}</span>
      </div>
    );
  }
  return (
    <div className="flex flex-1 flex-col items-start justify-center gap-2 py-6">
      <p className="text-sm text-destructive">{error || 'Failed to load section.'}</p>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

function CompactEmptySection({
  icon,
  title,
  reason,
}: {
  icon: React.ReactNode;
  title: string;
  reason: string;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center gap-2 rounded-lg border border-border/70 bg-card/60 px-4 py-3 text-xs">
      <div className="flex items-center gap-2 font-medium text-foreground whitespace-nowrap shrink-0">
        {icon}
        <span>{title}</span>
      </div>
      <span className="hidden sm:inline text-muted-foreground/50">·</span>
      <p className="text-muted-foreground">{reason}</p>
    </div>
  );
}

function ActivityTable({
  hits,
  systemNameToDisplay = new Map<string, string>(),
}: {
  hits: Record<string, unknown>[];
  systemNameToDisplay?: Map<string, string>;
}) {
  const [expandedIndex, setExpandedIndex] = useState<number | null>(null);

  useEffect(() => {
    setExpandedIndex(null);
  }, [hits]);

  return (
    <div className="divide-y divide-border">
      {hits.map((hit, index) => {
        const ts = (hit['@timestamp'] as string) ?? '';
        const rawSystemName = (hit.system_name as string) ?? '—';
        const systemDisplayName =
          systemNameToDisplay.get(rawSystemName) ?? rawSystemName;
        const compactSys = compactSystemLabel(systemDisplayName);
        const artifactKey = artifactTypeFromHit(hit);
        const info = getArtifactInfo(artifactKey);
        const Icon = info.icon;
        const isExpanded = expandedIndex === index;

        return (
          <div key={index} className="transition-colors">
            <div
              role="button"
              tabIndex={0}
              onClick={() => setExpandedIndex(isExpanded ? null : index)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  setExpandedIndex(isExpanded ? null : index);
                }
              }}
              className={cn(
                'px-3.5 py-2.5 cursor-pointer hover:bg-muted/35 space-y-1.5',
                isExpanded && 'bg-muted/25'
              )}
            >
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0 flex-wrap">
                  {isExpanded ? (
                    <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                  )}
                  <span className="text-xs text-muted-foreground whitespace-nowrap tabular-nums">
                    {formatTimestamp(ts)}
                  </span>
                  <span
                    className="text-xs text-foreground whitespace-nowrap"
                    title={systemDisplayName}
                  >
                    {compactSys}
                  </span>
                  <Badge
                    variant="outline"
                    className={cn(
                      'h-5 px-1.5 text-[10px] font-normal border-border bg-muted/50 whitespace-nowrap',
                      info.color
                    )}
                  >
                    <Icon className="h-2.5 w-2.5 mr-1" />
                    {info.name}
                  </Badge>
                </div>
                <span className="text-[11px] font-medium text-muted-foreground hover:text-foreground whitespace-nowrap shrink-0">
                  {isExpanded ? 'Hide' : 'Details'}
                </span>
              </div>

              <div className="pl-6 text-xs leading-relaxed break-words">
                {artifactKey === 'powershell' ? (
                  <span className="font-mono text-muted-foreground bg-muted px-2 py-1 rounded border border-border inline-block max-w-full whitespace-pre-wrap break-words">
                    {eventSummary(hit)}
                  </span>
                ) : (
                  <span className="text-foreground/85 break-words">
                    {eventSummary(hit)}
                  </span>
                )}
              </div>
            </div>

            {isExpanded && (
              <div className="px-3.5 pb-3 pl-9 bg-muted/15">
                <IdentityEventDetails
                  hit={hit}
                  systemDisplayName={compactSys}
                />
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
