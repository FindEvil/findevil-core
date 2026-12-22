"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Separator } from "@/components/ui/separator";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Loader2,
  Unplug,
  Info,
  BadgeCheck,
  RefreshCw,
  Pencil,
  CheckCircle2,
  XCircle,
  AlertTriangle,
} from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import { fetchCurrentUserShared } from "@/lib/shared-api-cache";
import {
  messageFromFailedApiResponse,
  parseApiResponseBody,
} from "@/lib/api-errors";
import { IntegrationProviderCard } from "@/components/IntegrationProviderCard";
import { SentinelOneLogo } from "@/components/SecurityToolLogos";
import {
  regionPrefixFromHost,
  sentinelOneServiceUsersHelp,
  validateCustomSentinelOneConsoleUrl,
  validateSentinelOneConsoleUrl,
  type SentinelOneHostSelection,
} from "@/lib/sentinelone-console-url";

export const SENTINELONE_SELECTION_OPTIONS = [
  { value: "console_url", label: "Console URL" },
  { value: "custom", label: "Custom (advanced)" },
] as const;

export type SentinelOneExpiryStatus =
  | "ok"
  | "warning_30"
  | "warning_7"
  | "expired"
  | "expiry_unknown"
  | string;

export interface SentinelOneSiteOption {
  id: string;
  name?: string;
}

export interface SentinelOneIntegrationStatus {
  configured: boolean;
  selection?: string;
  console_url?: string;
  site_id?: string;
  site_name?: string;
  token_created_at?: string | null;
  token_expires_at?: string | null;
  connected_at?: string | null;
  last_sync_at?: string | null;
  last_error?: string;
  updated_at?: string;
  region_prefix?: string | null;
  selection_label?: string;
  token_expiry_status?: SentinelOneExpiryStatus;
  token_saved?: boolean;
  host_sync_queued?: boolean;
  capability_refresh_queued?: boolean;
}

export interface SentinelOneCapabilityRow {
  id: string;
  label: string;
  available: boolean;
  reason?: string | null;
  status?: string;
}

export interface SentinelOneCapabilitiesPayload {
  configured?: boolean;
  connected?: boolean;
  connected_at?: string | null;
  last_sync_at?: string | null;
  last_error?: string;
  selection?: string;
  console_url?: string;
  site_id?: string;
  site_name?: string;
  token_created_at?: string | null;
  token_expires_at?: string | null;
  token_expiry_status?: SentinelOneExpiryStatus;
  hosts_synced_count?: number;
  tier?: string | null;
  features?: SentinelOneCapabilityRow[];
  probed_at?: string | null;
  cached?: boolean;
  probe_error?: string;
}

/** In-memory fingerprint so Save stays disabled until Test succeeds for the current inputs. */
function sentinelOneCredentialFingerprint(
  configured: boolean,
  selection: string,
  consoleUrl: string,
  siteId: string,
  apiToken: string
): string {
  const tokenPart =
    apiToken.trim() || (configured ? "__saved_token__" : "__missing_token__");
  return `${selection.trim()}|${consoleUrl.trim()}|${siteId.trim()}|${tokenPart}`;
}

function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return "Never";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

function formatDurationSince(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return null;
  const days = Math.floor((Date.now() - then) / (1000 * 60 * 60 * 24));
  if (days < 1) return "Less than a day";
  if (days === 1) return "1 day";
  if (days < 30) return `${days} days`;
  const months = Math.floor(days / 30);
  if (months < 12) return months === 1 ? "1 month" : `${months} months`;
  const years = Math.floor(months / 12);
  return years === 1 ? "1 year" : `${years} years`;
}

function expiryStatusLabel(status: string | undefined): string {
  if (status === "expired") return "token expired";
  if (status === "expiry_unknown" || !status) return "expiry unknown";
  if (status === "warning_7") return "expires within 7 days";
  if (status === "warning_30") return "expires within 30 days";
  if (status === "ok") return "valid";
  return status;
}

function expiryWarningCopy(
  status: string | undefined
): { text: string; strong: boolean } | null {
  if (status === "warning_30") {
    return { text: "API token expires within 30 days.", strong: false };
  }
  if (status === "warning_7") {
    return { text: "API token expires within 7 days.", strong: true };
  }
  if (status === "expired") {
    return { text: "token expired", strong: true };
  }
  return null;
}

function consoleHostDisplay(url: string | undefined): string {
  if (!url) return "—";
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

function ExpiryWarningAlert({
  status,
}: {
  status: string | undefined;
}) {
  const warning = expiryWarningCopy(status);
  if (!warning) return null;
  return (
    <Alert variant={warning.strong ? "destructive" : "default"} className="py-2">
      <AlertTriangle />
      <AlertTitle className="text-sm">
        {status === "expired" ? "token expired" : "Token expiry"}
      </AlertTitle>
      <AlertDescription className="text-xs">{warning.text}</AlertDescription>
    </Alert>
  );
}

/** shadcn Card in the grid; whole card opens the integration dialog. */
export function SentinelOneCaseCard({
  caseId,
  onSyncComplete,
}: {
  caseId: string;
  onSyncComplete?: () => void | Promise<void>;
}) {
  const [dialogOpen, setDialogOpen] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [expiryStatus, setExpiryStatus] = useState<string | undefined>(undefined);
  const [badgeLoading, setBadgeLoading] = useState(true);

  const refreshConfigured = useCallback(async () => {
    setBadgeLoading(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${caseId}/integrations/sentinelone/`
      );
      if (!res.ok) return;
      const data = (await res.json()) as SentinelOneIntegrationStatus;
      setConfigured(Boolean(data.configured));
      setExpiryStatus(data.configured ? data.token_expiry_status : undefined);
    } catch {
      setConfigured(false);
      setExpiryStatus(undefined);
    } finally {
      setBadgeLoading(false);
    }
  }, [caseId]);

  useEffect(() => {
    void refreshConfigured();
  }, [refreshConfigured]);

  return (
    <div className="flex flex-col gap-2">
      <IntegrationProviderCard
        name="SentinelOne"
        description="EDR platform for endpoint detection and response"
        icon={SentinelOneLogo}
        status={
          badgeLoading ? "loading" : configured ? "configured" : "not_connected"
        }
        idleActionLabel="Connect"
        onAction={() => setDialogOpen(true)}
      />
      {configured ? <ExpiryWarningAlert status={expiryStatus} /> : null}

      <SentinelOneIntegrationDialog
        caseId={caseId}
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        onSyncComplete={onSyncComplete}
        onIntegrationChange={refreshConfigured}
      />
    </div>
  );
}

export function SentinelOneIntegrationDialog({
  caseId,
  open,
  onOpenChange,
  onSyncComplete,
  onIntegrationChange,
}: {
  caseId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSyncComplete?: () => void | Promise<void>;
  onIntegrationChange?: () => void | Promise<void>;
}) {
  const [viewMode, setViewMode] = useState<"status" | "setup">("setup");
  const [configured, setConfigured] = useState(false);
  const [status, setStatus] = useState<SentinelOneIntegrationStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(false);

  const basePath = `/api/organizations/${caseId}/integrations/sentinelone`;

  const loadStatus = useCallback(async () => {
    setLoadingStatus(true);
    try {
      const res = await apiFetch(`${basePath}/`);
      let data: SentinelOneIntegrationStatus;
      try {
        data = (await res.json()) as SentinelOneIntegrationStatus;
      } catch {
        data = { configured: false };
      }
      if (!res.ok) {
        setStatus({ configured: false });
        setConfigured(false);
        return;
      }
      setStatus(data);
      setConfigured(Boolean(data.configured));
    } catch {
      setStatus({ configured: false });
      setConfigured(false);
    } finally {
      setLoadingStatus(false);
    }
  }, [basePath]);

  useEffect(() => {
    if (open) {
      void loadStatus();
    }
  }, [open, loadStatus]);

  useEffect(() => {
    if (!open) return;
    setViewMode(configured ? "status" : "setup");
  }, [open, configured]);

  const handleConfiguredChange = useCallback(async () => {
    await onIntegrationChange?.();
    await loadStatus();
  }, [loadStatus, onIntegrationChange]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[min(92vh,40rem)] w-[min(100%,36rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-lg">
        {viewMode === "status" && configured ? (
          <SentinelOneIntegrationStatusPanel
            basePath={basePath}
            status={status}
            loadingStatus={loadingStatus}
            onEditCredentials={() => setViewMode("setup")}
            onDisconnect={() => {
              onOpenChange(false);
              void onIntegrationChange?.();
            }}
            onSyncComplete={onSyncComplete}
            onRefreshStatus={loadStatus}
          />
        ) : (
          <SentinelOneIntegrationSetupPanel
            basePath={basePath}
            status={status}
            loading={loadingStatus}
            onBack={configured ? () => setViewMode("status") : undefined}
            onSaved={handleConfiguredChange}
            onSyncComplete={onSyncComplete}
            onIntegrationChange={onIntegrationChange}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}

function SentinelOneIntegrationStatusPanel({
  basePath,
  status,
  loadingStatus,
  onEditCredentials,
  onDisconnect,
  onSyncComplete,
  onRefreshStatus,
}: {
  basePath: string;
  status: SentinelOneIntegrationStatus | null;
  loadingStatus: boolean;
  onEditCredentials: () => void;
  onDisconnect: () => void;
  onSyncComplete?: () => void | Promise<void>;
  onRefreshStatus: () => Promise<void>;
}) {
  const { toast } = useToast();
  const [capabilities, setCapabilities] =
    useState<SentinelOneCapabilitiesPayload | null>(null);
  const [loadingCapabilities, setLoadingCapabilities] = useState(false);
  const [refreshingCapabilities, setRefreshingCapabilities] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);

  const loadCapabilities = useCallback(
    async (refresh = false) => {
      if (refresh) {
        setRefreshingCapabilities(true);
      } else {
        setLoadingCapabilities(true);
      }
      try {
        const url = `${basePath}/capabilities/${refresh ? "?refresh=1" : ""}`;
        const res = await apiFetch(url);
        const text = await res.text();
        const parsed = parseApiResponseBody<SentinelOneCapabilitiesPayload>(text);
        if (!res.ok || !parsed.parseOk) {
          throw new Error(
            messageFromFailedApiResponse(
              res.status,
              text,
              parsed,
              "Could not load integration capabilities"
            )
          );
        }
        setCapabilities(parsed.data);
      } catch (e) {
        toast({
          title: "Could not load capabilities",
          description: e instanceof Error ? e.message : "Try again.",
          variant: "destructive",
        });
      } finally {
        setLoadingCapabilities(false);
        setRefreshingCapabilities(false);
      }
    },
    [basePath, toast]
  );

  useEffect(() => {
    void loadCapabilities(false);
  }, [loadCapabilities]);

  const connectedAt = capabilities?.connected_at ?? status?.connected_at;
  const connectedDuration = formatDurationSince(connectedAt);
  const lastSyncAt = capabilities?.last_sync_at ?? status?.last_sync_at;
  const lastError = capabilities?.last_error ?? status?.last_error;
  const expiryStatus =
    capabilities?.token_expiry_status ?? status?.token_expiry_status;
  const expiresAt = capabilities?.token_expires_at ?? status?.token_expires_at;
  const connectedOk =
    Boolean(capabilities?.connected ?? status?.configured) &&
    expiryStatus !== "expired";

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const res = await apiFetch(`${basePath}/verify/`, { method: "POST" });
      const text = await res.text();
      const parsed = parseApiResponseBody<{
        ok?: boolean;
        error?: string;
        detail?: string;
      }>(text);
      if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Verification failed")
        );
      }
      toast({
        title: "Connection verified",
        description: parsed.data.detail ?? "Saved API token can reach the bound site.",
      });
      await onRefreshStatus();
      await loadCapabilities(true);
    } catch (e) {
      toast({
        title: "Verification failed",
        description: e instanceof Error ? e.message : "Could not verify access.",
        variant: "destructive",
      });
    } finally {
      setVerifying(false);
    }
  };

  const handleSync = async () => {
    setSyncing(true);
    try {
      const res = await apiFetch(`${basePath}/sync/`, { method: "POST" });
      const text = await res.text();
      const parsed = parseApiResponseBody<{
        ok?: boolean;
        error?: string;
        token_expiry_status?: string;
        host_sync_queued?: boolean;
      }>(text);
      if (!res.ok || !parsed.parseOk || parsed.data.ok === false) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Sync failed")
        );
      }
      toast({
        title: parsed.data.host_sync_queued ? "Sync queued" : "Sync complete",
        description: parsed.data.host_sync_queued
          ? "Endpoint inventory and alerts are syncing in the background."
          : "SentinelOne inventory and alerts sync finished.",
      });
      await onRefreshStatus();
      await loadCapabilities(false);
      window.setTimeout(() => {
        void loadCapabilities(false);
        void Promise.resolve(onSyncComplete?.());
      }, 2500);
    } catch (e) {
      toast({
        title: "Sync failed",
        description: e instanceof Error ? e.message : "Could not queue host sync.",
        variant: "destructive",
      });
    } finally {
      setSyncing(false);
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    try {
      const res = await apiFetch(`${basePath}/`, { method: "DELETE" });
      if (!res.ok && res.status !== 204) {
        throw new Error("Disconnect failed");
      }
      toast({
        title: "Disconnected",
        description: "SentinelOne credentials were removed for this organization.",
      });
      onDisconnect();
    } catch (e) {
      toast({
        title: "Disconnect failed",
        description: e instanceof Error ? e.message : "Try again.",
        variant: "destructive",
      });
    } finally {
      setDisconnecting(false);
    }
  };

  const features = capabilities?.features ?? [];

  return (
    <>
      <DialogHeader className="shrink-0 gap-2 px-6 pb-3 pt-6 pr-12 text-left sm:text-left">
        <div className="flex flex-wrap items-center gap-2">
          <DialogTitle className="text-lg">SentinelOne</DialogTitle>
          {!loadingStatus && (
            <Badge variant={connectedOk ? "default" : "secondary"} className="text-xs">
              {connectedOk
                ? "Connected"
                : loadingCapabilities
                  ? "Checking…"
                  : expiryStatus === "expired"
                    ? "token expired"
                    : "Issue"}
            </Badge>
          )}
        </div>
        <DialogDescription className="text-xs">
          {consoleHostDisplay(capabilities?.console_url ?? status?.console_url)}{" "}
          · {capabilities?.site_name || status?.site_name || status?.site_id || "—"}
        </DialogDescription>
      </DialogHeader>

      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-6 pb-4">
        {loadingStatus ? (
          <div className="flex items-center gap-2 py-6 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" />
            Loading…
          </div>
        ) : (
          <div className="flex flex-col gap-5">
            <div className="grid grid-cols-2 gap-3 rounded-lg border bg-muted/20 p-3 text-center text-sm sm:grid-cols-4">
              <div>
                <p className="text-xs text-muted-foreground">Connected</p>
                <p className="mt-0.5 font-medium">
                  {connectedDuration ?? formatShortDate(connectedAt)}
                </p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Last sync</p>
                <p className="mt-0.5 font-medium">{formatShortDate(lastSyncAt)}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Hosts</p>
                <p className="mt-0.5 font-medium">
                  {capabilities?.hosts_synced_count ?? "—"}
                </p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Token expiry</p>
                <p className="mt-0.5 font-medium">
                  {expiresAt
                    ? formatShortDate(expiresAt)
                    : expiryStatusLabel(expiryStatus)}
                </p>
              </div>
            </div>

            <ExpiryWarningAlert status={expiryStatus} />

            {expiryStatus === "expiry_unknown" || !expiryStatus ? (
              <p className="text-xs text-muted-foreground">expiry unknown</p>
            ) : expiryStatus === "expired" ? (
              <p className="text-xs text-destructive">token expired</p>
            ) : (
              <p className="text-xs text-muted-foreground">
                Token expiry: {formatShortDate(expiresAt)} (
                {expiryStatusLabel(expiryStatus)})
              </p>
            )}

            {lastError ? (
              <Alert variant="destructive" className="py-2">
                <AlertDescription className="text-xs break-words">{lastError}</AlertDescription>
              </Alert>
            ) : null}

            <section className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-medium">Features</h3>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7 px-2 text-xs"
                  disabled={loadingCapabilities || refreshingCapabilities}
                  onClick={() => void loadCapabilities(true)}
                >
                  {refreshingCapabilities ? (
                    <Loader2 className="size-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="size-3.5" />
                  )}
                  <span className="sr-only">Refresh capabilities</span>
                </Button>
              </div>
              {loadingCapabilities ? (
                <div className="flex items-center gap-2 py-3 text-xs text-muted-foreground">
                  <Loader2 className="size-3.5 animate-spin" />
                  Checking access…
                </div>
              ) : features.length > 0 ? (
                <ul className="space-y-1.5 text-sm">
                  {features.map((cap) => {
                    const unavailable = !cap.available;
                    return (
                      <li key={cap.id} className="flex flex-col gap-0.5">
                        {unavailable ? (
                          <Button
                            type="button"
                            variant="ghost"
                            disabled
                            className="h-auto w-full justify-start px-0 text-muted-foreground"
                          >
                            <XCircle data-icon="inline-start" />
                            {cap.label}
                          </Button>
                        ) : (
                          <div className="flex items-center gap-2">
                            <CheckCircle2 className="size-4 shrink-0 text-primary" />
                            <span>{cap.label}</span>
                          </div>
                        )}
                        {unavailable && cap.reason ? (
                          <p className="pl-6 text-xs text-muted-foreground">{cap.reason}</p>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <p className="text-xs text-muted-foreground">
                  {capabilities?.probe_error || "Capabilities have not been probed yet."}
                </p>
              )}
              {capabilities?.tier ? (
                <p className="text-xs text-muted-foreground">
                  License tier: {capabilities.tier}
                </p>
              ) : null}
            </section>
          </div>
        )}
      </div>

      <Separator className="shrink-0" />

      <DialogFooter className="shrink-0 flex flex-row flex-wrap justify-start gap-2 border-0 px-6 py-4 sm:justify-start">
        <Button size="sm" variant="outline" onClick={() => void handleVerify()} disabled={verifying}>
          {verifying ? (
            <Loader2 className="animate-spin" data-icon="inline-start" />
          ) : (
            <BadgeCheck data-icon="inline-start" />
          )}
          Verify
        </Button>
        <Button size="sm" variant="outline" onClick={() => void handleSync()} disabled={syncing}>
          {syncing ? (
            <Loader2 className="animate-spin" data-icon="inline-start" />
          ) : (
            <RefreshCw data-icon="inline-start" />
          )}
          Sync now
        </Button>
        <Button size="sm" variant="secondary" onClick={onEditCredentials}>
          <Pencil data-icon="inline-start" />
          Edit
        </Button>
        <Button
          size="sm"
          variant="ghost"
          className="text-destructive hover:text-destructive"
          onClick={() => void handleDisconnect()}
          disabled={disconnecting}
        >
          {disconnecting ? (
            <Loader2 className="animate-spin" data-icon="inline-start" />
          ) : (
            <Unplug data-icon="inline-start" />
          )}
          Disconnect
        </Button>
      </DialogFooter>
    </>
  );
}

function SentinelOneIntegrationSetupPanel({
  basePath,
  status,
  loading,
  onBack,
  onSaved,
  onSyncComplete,
  onIntegrationChange,
}: {
  basePath: string;
  status: SentinelOneIntegrationStatus | null;
  loading: boolean;
  onBack?: () => void;
  onSaved: () => void | Promise<void>;
  onSyncComplete?: () => void | Promise<void>;
  onIntegrationChange?: () => void | Promise<void>;
}) {
  const { toast } = useToast();
  const [saving, setSaving] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [testingConnection, setTestingConnection] = useState(false);
  const [testedFingerprint, setTestedFingerprint] = useState<string | null>(null);
  const [isStaff, setIsStaff] = useState(false);
  const [sites, setSites] = useState<SentinelOneSiteOption[]>([]);
  const [needsSiteChoice, setNeedsSiteChoice] = useState(false);

  const [selection, setSelection] = useState<SentinelOneHostSelection>("console_url");
  const [consoleUrl, setConsoleUrl] = useState("");
  const [siteId, setSiteId] = useState("");
  const [siteName, setSiteName] = useState("");
  const [apiToken, setApiToken] = useState("");

  const configured = Boolean(status?.configured);

  useEffect(() => {
    void (async () => {
      try {
        const me = await fetchCurrentUserShared<{ is_staff?: boolean }>();
        if (!me) return;
        setIsStaff(Boolean(me.is_staff));
      } catch {
        setIsStaff(false);
      }
    })();
  }, []);

  useEffect(() => {
    if (status?.configured) {
      const nextSelection =
        status.selection === "custom" ? "custom" : "console_url";
      setSelection(nextSelection);
      setConsoleUrl(status.console_url || "");
      setSiteId(status.site_id || "");
      setSiteName(status.site_name || "");
      setApiToken("");
      setSites(
        status.site_id
          ? [{ id: status.site_id, name: status.site_name || status.site_id }]
          : []
      );
      setNeedsSiteChoice(false);
    }
  }, [status]);

  useEffect(() => {
    setTestedFingerprint(null);
  }, [basePath]);

  const credentialFingerprint = useMemo(
    () =>
      sentinelOneCredentialFingerprint(
        configured,
        selection,
        consoleUrl,
        siteId,
        apiToken
      ),
    [configured, selection, consoleUrl, siteId, apiToken]
  );

  const noCredentialChanges =
    configured &&
    selection === (status?.selection === "custom" ? "custom" : "console_url") &&
    consoleUrl.trim() === (status?.console_url || "").trim() &&
    siteId.trim() === (status?.site_id || "").trim() &&
    !apiToken.trim();

  const testPassedForCurrentInput =
    testedFingerprint !== null && testedFingerprint === credentialFingerprint;

  const saveDisabled =
    loading ||
    saving ||
    (needsSiteChoice && !siteId.trim()) ||
    (!noCredentialChanges && !testPassedForCurrentInput);

  const detectedRegionPrefix = useMemo(
    () => regionPrefixFromHost(consoleUrl),
    [consoleUrl]
  );

  const serviceUsersHelp = useMemo(
    () => sentinelOneServiceUsersHelp(consoleUrl, siteId || status?.site_id, selection),
    [consoleUrl, siteId, status?.site_id, selection]
  );

  const selectionOptions = useMemo(
    () =>
      SENTINELONE_SELECTION_OPTIONS.filter(
        (opt) => opt.value !== "custom" || isStaff || selection === "custom"
      ),
    [isStaff, selection]
  );

  const normalizeConsoleInput = (): string | null => {
    try {
      if (selection === "custom") {
        return validateCustomSentinelOneConsoleUrl(consoleUrl, { isAdmin: isStaff });
      }
      return validateSentinelOneConsoleUrl(consoleUrl);
    } catch (e) {
      toast({
        title: "Invalid console URL",
        description: e instanceof Error ? e.message : "Enter a valid https console host.",
        variant: "destructive",
      });
      return null;
    }
  };

  const buildCredentialBody = (
    origin: string,
    includeSite: boolean
  ): Record<string, string> => {
    const body: Record<string, string> = {
      selection,
      console_url: origin,
    };
    if (includeSite && siteId.trim()) {
      body.site_id = siteId.trim();
      if (siteName.trim()) body.site_name = siteName.trim();
    }
    const tokenTrim = apiToken.trim();
    if (tokenTrim) body.api_token = tokenTrim;
    return body;
  };

  const handleTestConnection = async () => {
    if (!configured && !apiToken.trim()) {
      toast({
        title: "API token required",
        description: "Enter the Service User API token to test the connection.",
        variant: "destructive",
      });
      return;
    }

    const origin = normalizeConsoleInput();
    if (!origin) return;

    setTestingConnection(true);
    try {
      const res = await apiFetch(`${basePath}/test/`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildCredentialBody(origin, true)),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{
        ok?: boolean;
        error?: string;
        detail?: string;
        selection?: string;
        console_url?: string;
        sites?: SentinelOneSiteOption[];
        needs_site_choice?: boolean;
        site_id?: string | null;
        token_expiry_status?: string;
        region_prefix?: string | null;
      }>(text);
      if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Connection test failed")
        );
      }

      const nextSites = (parsed.data.sites ?? []).map((site) => ({
        id: String(site.id),
        name: site.name || String(site.id),
      }));
      setSites(nextSites);
      if (parsed.data.console_url) {
        setConsoleUrl(parsed.data.console_url);
      }
      if (parsed.data.selection === "custom" || parsed.data.selection === "console_url") {
        setSelection(parsed.data.selection);
      }

      const returnedSiteId =
        parsed.data.site_id != null && String(parsed.data.site_id).trim()
          ? String(parsed.data.site_id)
          : "";
      const mustChoose = Boolean(parsed.data.needs_site_choice) && nextSites.length > 1;

      if (mustChoose && !returnedSiteId) {
        setNeedsSiteChoice(true);
        setSiteId("");
        setTestedFingerprint(null);
        toast({
          title: "Choose a site",
          description: "This token can see more than one site. Pick one, then test again.",
        });
        return;
      }

      const boundSiteId = returnedSiteId || (nextSites.length === 1 ? nextSites[0].id : siteId);
      if (boundSiteId) {
        setSiteId(boundSiteId);
        const match = nextSites.find((s) => s.id === boundSiteId);
        if (match?.name) setSiteName(match.name);
      }
      setNeedsSiteChoice(false);

      const nextFingerprint = sentinelOneCredentialFingerprint(
        configured,
        (parsed.data.selection as SentinelOneHostSelection | undefined) || selection,
        parsed.data.console_url || origin,
        boundSiteId,
        apiToken
      );
      setTestedFingerprint(nextFingerprint);
      toast({
        title: "Connection OK",
        description:
          parsed.data.detail ??
          "Connected to SentinelOne. Nothing was saved yet—you can save when ready.",
      });
    } catch (e) {
      setTestedFingerprint(null);
      toast({
        title: "Connection test failed",
        description:
          e instanceof Error
            ? e.message
            : "Could not reach SentinelOne with these credentials.",
        variant: "destructive",
      });
    } finally {
      setTestingConnection(false);
    }
  };

  const handleSave = async () => {
    if (!configured && !apiToken.trim()) {
      toast({
        title: "API token required",
        description: "Enter the Service User API token when connecting for the first time.",
        variant: "destructive",
      });
      return;
    }
    if (!siteId.trim()) {
      toast({
        title: "Site required",
        description: "Choose the site this token should bind to, then test the connection.",
        variant: "destructive",
      });
      return;
    }

    const origin = normalizeConsoleInput();
    if (!origin) return;

    setSaving(true);
    try {
      const res = await apiFetch(`${basePath}/`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildCredentialBody(origin, true)),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<SentinelOneIntegrationStatus>(text);
      if (!res.ok || !parsed.parseOk) {
        throw new Error(messageFromFailedApiResponse(res.status, text, parsed, "Save failed"));
      }
      setApiToken("");
      setTestedFingerprint(
        sentinelOneCredentialFingerprint(
          true,
          parsed.data.selection || selection,
          parsed.data.console_url || origin,
          parsed.data.site_id || siteId,
          ""
        )
      );
      toast({
        title: "Saved",
        description: parsed.data.host_sync_queued
          ? "Credentials saved. Endpoint inventory and alerts are syncing in the background."
          : "SentinelOne credentials stored. Capabilities are refreshing.",
      });
      await onIntegrationChange?.();
      await onSaved();
      window.setTimeout(() => {
        void Promise.resolve(onSyncComplete?.());
      }, 2500);
    } catch (e) {
      toast({
        title: "Could not save",
        description: e instanceof Error ? e.message : "Save failed",
        variant: "destructive",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const res = await apiFetch(`${basePath}/verify/`, { method: "POST" });
      const text = await res.text();
      const parsed = parseApiResponseBody<{ ok?: boolean; error?: string; detail?: string }>(
        text
      );
      if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Verification failed")
        );
      }
      toast({
        title: "Connection verified",
        description: parsed.data.detail ?? "Saved API token can reach the bound site.",
      });
    } catch (e) {
      toast({
        title: "Verification failed",
        description: e instanceof Error ? e.message : "Could not confirm access.",
        variant: "destructive",
      });
    } finally {
      setVerifying(false);
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    try {
      const res = await apiFetch(`${basePath}/`, { method: "DELETE" });
      if (!res.ok && res.status !== 204) {
        throw new Error("Disconnect failed");
      }
      toast({
        title: "Disconnected",
        description: "SentinelOne credentials were removed.",
      });
      await onIntegrationChange?.();
      await onSaved();
    } catch (e) {
      toast({
        title: "Disconnect failed",
        description: e instanceof Error ? e.message : "Try again.",
        variant: "destructive",
      });
    } finally {
      setDisconnecting(false);
    }
  };

  return (
    <>
      <DialogHeader className="shrink-0 gap-1.5 px-6 pb-2 pt-6 pr-12 text-left sm:text-left">
        <DialogTitle>
          {configured ? "Edit SentinelOne credentials" : "Connect SentinelOne"}
        </DialogTitle>
        <DialogDescription>
          {configured
            ? "Update the console URL, site, or API token. Test before saving changes."
            : "Connect with a site-scoped Service User API token from the SentinelOne console."}
        </DialogDescription>
      </DialogHeader>

      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-6 py-4">
        <Alert className="border-primary/30 bg-muted/40">
          <Info />
          <AlertTitle className="text-sm">Set up a Service User</AlertTitle>
          <AlertDescription className="mt-2 text-xs">
            <p>
              Create a <strong>site-scoped Service User</strong> and copy its API token.
              Find Evil Core uses this token for read-only inventory, alerts, and file fetch.
            </p>
            {serviceUsersHelp.kind === "link" ? (
              <p className="mt-2">
                <a
                  href={serviceUsersHelp.href}
                  target={serviceUsersHelp.target}
                  rel={serviceUsersHelp.rel}
                  className="font-medium text-foreground underline underline-offset-2 hover:text-primary"
                >
                  Open Service Users
                </a>{" "}
                for the selected site.
              </p>
            ) : (
              <p className="mt-2">{serviceUsersHelp.text}</p>
            )}
          </AlertDescription>
        </Alert>

        {loading ? (
          <div className="flex items-center gap-2 py-4 text-sm text-muted-foreground">
            <Loader2 className="animate-spin" />
            Loading…
          </div>
        ) : (
          <div className="mt-4 flex flex-col gap-3">
            <div className="flex flex-col gap-2">
              <Label htmlFor="s1-dlg-selection">Host selection</Label>
              <Select
                value={selection}
                onValueChange={(value) => {
                  const next = value as SentinelOneHostSelection;
                  setSelection(next);
                  setTestedFingerprint(null);
                  setNeedsSiteChoice(false);
                }}
              >
                <SelectTrigger id="s1-dlg-selection" className="w-full">
                  <SelectValue placeholder="Select host type" />
                </SelectTrigger>
                <SelectContent>
                  {selectionOptions.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {selection === "custom" ? (
                <p className="text-xs text-muted-foreground">
                  Custom hosts are available to admins only.
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">
                  Paste the console URL or hostname (*.sentinelone.net or *.sentinelone.com).
                </p>
              )}
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="s1-dlg-console-url">
                {selection === "custom" ? "Custom console URL" : "Console URL"}
              </Label>
              <Input
                id="s1-dlg-console-url"
                className="font-mono"
                placeholder={
                  selection === "custom"
                    ? "https://s1.example.internal"
                    : "https://usea1-contoso.sentinelone.net"
                }
                value={consoleUrl}
                onChange={(e) => {
                  setConsoleUrl(e.target.value);
                  setTestedFingerprint(null);
                }}
                autoComplete="off"
              />
            </div>
            {detectedRegionPrefix ? (
              <div className="flex flex-col gap-2">
                <Label htmlFor="s1-dlg-region-prefix">Region prefix</Label>
                <Input
                  id="s1-dlg-region-prefix"
                  className="font-mono"
                  value={detectedRegionPrefix}
                  readOnly
                  aria-readonly="true"
                />
              </div>
            ) : null}
            <div className="flex flex-col gap-2">
              <Label htmlFor="s1-dlg-api-token">API token</Label>
              <Input
                id="s1-dlg-api-token"
                type="password"
                value={apiToken}
                onChange={(e) => {
                  setApiToken(e.target.value);
                  setTestedFingerprint(null);
                }}
                placeholder={
                  configured ? "Leave blank to keep existing" : "From Service User API token"
                }
                autoComplete="new-password"
              />
            </div>
            {needsSiteChoice || sites.length > 1 || (configured && siteId) ? (
              <div className="flex flex-col gap-2">
                <Label htmlFor="s1-dlg-site">Site</Label>
                <Select
                  value={siteId || undefined}
                  onValueChange={(value) => {
                    setSiteId(value);
                    const match = sites.find((s) => s.id === value);
                    setSiteName(match?.name || "");
                    setTestedFingerprint(null);
                    setNeedsSiteChoice(false);
                  }}
                >
                  <SelectTrigger id="s1-dlg-site" className="w-full">
                    <SelectValue placeholder="Select a site" />
                  </SelectTrigger>
                  <SelectContent>
                    {(sites.length > 0
                      ? sites
                      : siteId
                        ? [{ id: siteId, name: siteName || siteId }]
                        : []
                    ).map((site) => (
                      <SelectItem key={site.id} value={site.id}>
                        {site.name || site.id}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {needsSiteChoice ? (
                  <p className="text-xs text-muted-foreground">
                    This token sees more than one site. Choose one, then test again.
                  </p>
                ) : null}
              </div>
            ) : null}
          </div>
        )}
      </div>

      <Separator className="shrink-0" />

      <DialogFooter className="shrink-0 flex flex-row flex-wrap justify-start gap-2 border-0 px-6 py-4 sm:justify-start">
        {onBack ? (
          <Button size="sm" variant="ghost" onClick={onBack}>
            Back to status
          </Button>
        ) : null}
        <Button
          size="sm"
          variant={configured ? "outline" : "default"}
          onClick={() => void handleTestConnection()}
          disabled={loading || testingConnection}
        >
          {testingConnection ? (
            <Loader2 className="animate-spin" data-icon="inline-start" />
          ) : (
            <BadgeCheck data-icon="inline-start" />
          )}
          Test connection
        </Button>
        <Button size="sm" onClick={() => void handleSave()} disabled={saveDisabled}>
          {saving ? <Loader2 className="animate-spin" data-icon="inline-start" /> : null}
          Save integration
        </Button>
        {configured ? (
          <>
            <Button
              size="sm"
              variant="outline"
              onClick={() => void handleVerify()}
              disabled={loading || verifying}
            >
              {verifying ? (
                <Loader2 className="animate-spin" data-icon="inline-start" />
              ) : (
                <BadgeCheck data-icon="inline-start" />
              )}
              Verify access
            </Button>
            <Button
              size="sm"
              variant="ghost"
              className="text-destructive hover:text-destructive"
              onClick={() => void handleDisconnect()}
              disabled={loading || disconnecting}
            >
              {disconnecting ? (
                <Loader2 className="animate-spin" data-icon="inline-start" />
              ) : (
                <Unplug data-icon="inline-start" />
              )}
              Disconnect
            </Button>
          </>
        ) : null}
      </DialogFooter>
    </>
  );
}
