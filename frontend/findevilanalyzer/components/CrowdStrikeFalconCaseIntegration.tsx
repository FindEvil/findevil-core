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
  Minus,
} from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import {
  messageFromFailedApiResponse,
  parseApiResponseBody,
} from "@/lib/api-errors";
import { IntegrationProviderCard } from "@/components/IntegrationProviderCard";
import { CrowdStrikeLogo } from "@/components/SecurityToolLogos";
import { falconApiClientsConsoleUrl } from "@/lib/falcon-console-url";

export const FALCON_REGION_OPTIONS = [
  { value: "us-1", label: "US-1", url: "https://api.crowdstrike.com" },
  { value: "us-2", label: "US-2", url: "https://api.us-2.crowdstrike.com" },
  { value: "eu-1", label: "EU-1", url: "https://api.eu-1.crowdstrike.com" },
  {
    value: "us-gov-1",
    label: "US-GOV-1",
    url: "https://api.laggar.gcw.crowdstrike.com",
  },
  {
    value: "us-gov-2",
    label: "US-GOV-2",
    url: "https://api.us-gov-2.crowdstrike.mil",
  },
  { value: "custom", label: "Custom (advanced)", url: "" },
] as const;

export type FalconRegionCode = (typeof FALCON_REGION_OPTIONS)[number]["value"];

function regionFromBaseUrl(url: string | undefined): FalconRegionCode {
  const normalized = (url || "").trim().replace(/\/+$/, "").toLowerCase();
  const match = FALCON_REGION_OPTIONS.find(
    (opt) => opt.value !== "custom" && opt.url.toLowerCase() === normalized
  );
  return match?.value ?? (normalized ? "custom" : "us-1");
}

function labelForRegion(region: string | undefined): string {
  const match = FALCON_REGION_OPTIONS.find((opt) => opt.value === region);
  return match?.label ?? region ?? "—";
}

/** In-memory fingerprint so Save stays disabled until Test succeeds for the current inputs. */
function falconCredentialFingerprint(
  configured: boolean,
  apiRegion: string,
  apiBaseUrl: string,
  clientId: string,
  clientSecret: string
): string {
  const region = apiRegion.trim() || "us-1";
  const u = region === "custom" ? apiBaseUrl.trim() : region;
  const idPart = clientId.trim() || (configured ? "__saved_client_id__" : "");
  const secPart =
    clientSecret.trim() ||
    (configured ? "__saved_client_secret__" : "__missing_secret__");
  return `${u}|${idPart}|${secPart}`;
}

export interface FalconIntegrationStatus {
  configured: boolean;
  api_region?: string;
  api_base_url?: string;
  client_id_masked?: string;
  connected_at?: string | null;
  last_sync_at?: string | null;
  last_error?: string;
  updated_at?: string;
  host_sync_queued?: boolean;
  region_switched?: boolean;
  region_label?: string;
  verification?: {
    hosts_read?: boolean;
    detail?: string;
  };
}

export type FalconPermissionStatus = "granted" | "denied" | "unknown";

export interface FalconPermissionRow {
  scope: string;
  read: FalconPermissionStatus;
  write: FalconPermissionStatus;
  read_detail?: string | null;
  write_detail?: string | null;
  required_for?: string[];
}

export interface FalconCapabilityRow {
  id: string;
  label: string;
  available: boolean;
  reason?: string | null;
}

export interface FalconCapabilitiesPayload {
  configured?: boolean;
  oauth_ok?: boolean;
  connected_at?: string | null;
  last_sync_at?: string | null;
  last_error?: string;
  api_region?: string;
  api_base_url?: string;
  client_id_masked?: string;
  hosts_synced_count?: number;
  permissions?: FalconPermissionRow[];
  capabilities?: FalconCapabilityRow[];
  limitations?: string[];
  probed_at?: string | null;
  cached?: boolean;
  probe_error?: string;
}

function formatScopeLabel(scope: string): string {
  return scope
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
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

function regionDisplay(
  region: string | undefined,
  url: string | undefined
): string {
  if (region && region !== "custom") {
    return labelForRegion(region);
  }
  if (!url) return region ? labelForRegion(region) : "—";
  try {
    return new URL(url).host.replace(/^api\./, "");
  } catch {
    return url;
  }
}

function PermissionCell({ status }: { status: FalconPermissionStatus }) {
  if (status === "granted") {
    return <CheckCircle2 className="mx-auto size-4 text-primary" aria-label="Granted" />;
  }
  if (status === "denied") {
    return <XCircle className="mx-auto size-4 text-destructive" aria-label="Denied" />;
  }
  return <Minus className="mx-auto size-4 text-muted-foreground" aria-label="Unknown" />;
}

/** shadcn Card in the grid; whole card opens the integration dialog. */
export function CrowdStrikeFalconCaseCard({
  caseId,
  onSyncComplete,
}: {
  caseId: string;
  onSyncComplete?: () => void | Promise<void>;
}) {
  const [dialogOpen, setDialogOpen] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [badgeLoading, setBadgeLoading] = useState(true);

  const refreshConfigured = useCallback(async () => {
    setBadgeLoading(true);
    try {
      const res = await apiFetch(`/api/organizations/${caseId}/integrations/crowdstrike/`);
      if (!res.ok) return;
      const data = (await res.json()) as FalconIntegrationStatus;
      setConfigured(Boolean(data.configured));
    } catch {
      setConfigured(false);
    } finally {
      setBadgeLoading(false);
    }
  }, [caseId]);

  useEffect(() => {
    void refreshConfigured();
  }, [refreshConfigured]);

  const openDialog = () => setDialogOpen(true);

  return (
    <>
      <IntegrationProviderCard
        name="CrowdStrike Falcon"
        description="EDR platform for endpoint detection and response"
        icon={CrowdStrikeLogo}
        status={
          badgeLoading ? "loading" : configured ? "configured" : "not_connected"
        }
        idleActionLabel="Connect"
        onAction={openDialog}
      />

      <CrowdStrikeFalconIntegrationDialog
        caseId={caseId}
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        onSyncComplete={onSyncComplete}
        onIntegrationChange={refreshConfigured}
      />
    </>
  );
}

export function CrowdStrikeFalconIntegrationDialog({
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
  const [status, setStatus] = useState<FalconIntegrationStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(false);

  const basePath = `/api/organizations/${caseId}/integrations/crowdstrike`;

  const loadStatus = useCallback(async () => {
    setLoadingStatus(true);
    try {
      const res = await apiFetch(basePath);
      let data: FalconIntegrationStatus;
      try {
        data = (await res.json()) as FalconIntegrationStatus;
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
          <FalconIntegrationStatusPanel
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
          <FalconIntegrationSetupPanel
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

function FalconIntegrationStatusPanel({
  basePath,
  status,
  loadingStatus,
  onEditCredentials,
  onDisconnect,
  onSyncComplete,
  onRefreshStatus,
}: {
  basePath: string;
  status: FalconIntegrationStatus | null;
  loadingStatus: boolean;
  onEditCredentials: () => void;
  onDisconnect: () => void;
  onSyncComplete?: () => void | Promise<void>;
  onRefreshStatus: () => Promise<void>;
}) {
  const { toast } = useToast();
  const [capabilities, setCapabilities] = useState<FalconCapabilitiesPayload | null>(null);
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
        const parsed = parseApiResponseBody<FalconCapabilitiesPayload>(text);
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
        description: parsed.data.detail ?? "OAuth and Hosts API access confirmed.",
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
      const parsed = parseApiResponseBody<{ error?: string; total?: number }>(text);
      if (!res.ok || !parsed.parseOk) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Host sync failed")
        );
      }
      toast({
        title: "Host sync complete",
        description: `Synced ${parsed.data.total ?? 0} host(s) from Falcon.`,
      });
      await onRefreshStatus();
      await loadCapabilities(false);
      await Promise.resolve(onSyncComplete?.());
    } catch (e) {
      toast({
        title: "Sync failed",
        description: e instanceof Error ? e.message : "Could not sync hosts.",
        variant: "destructive",
      });
    } finally {
      setSyncing(false);
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    try {
      const res = await apiFetch(basePath, { method: "DELETE" });
      if (!res.ok && res.status !== 204) {
        throw new Error("Disconnect failed");
      }
      toast({
        title: "Disconnected",
        description: "CrowdStrike credentials were removed for this organization.",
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

  return (
    <>
      <DialogHeader className="shrink-0 gap-2 px-6 pb-3 pt-6 pr-12 text-left sm:text-left">
        <div className="flex flex-wrap items-center gap-2">
          <DialogTitle className="text-lg">CrowdStrike Falcon</DialogTitle>
          {!loadingStatus && (
            <Badge variant={capabilities?.oauth_ok ? "default" : "secondary"} className="text-xs">
              {capabilities?.oauth_ok ? "Connected" : loadingCapabilities ? "Checking…" : "Issue"}
            </Badge>
          )}
        </div>
        <DialogDescription className="text-xs">
          {regionDisplay(
            capabilities?.api_region ?? status?.api_region,
            capabilities?.api_base_url ?? status?.api_base_url
          )}{" "}
          · {capabilities?.client_id_masked ?? status?.client_id_masked ?? "—"}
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
            <div className="grid grid-cols-3 gap-3 rounded-lg border bg-muted/20 p-3 text-center text-sm">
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
                <p className="mt-0.5 font-medium">{capabilities?.hosts_synced_count ?? "—"}</p>
              </div>
            </div>

            {lastError ? (
              <Alert variant="destructive" className="py-2">
                <AlertDescription className="text-xs break-words">{lastError}</AlertDescription>
              </Alert>
            ) : null}

            <section className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-medium">API permissions</h3>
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
                  <span className="sr-only">Refresh permissions</span>
                </Button>
              </div>
              {loadingCapabilities ? (
                <div className="flex items-center gap-2 py-3 text-xs text-muted-foreground">
                  <Loader2 className="size-3.5 animate-spin" />
                  Checking access…
                </div>
              ) : (
                <div className="overflow-hidden rounded-md border text-sm">
                  <div className="grid grid-cols-[1fr_3rem_3rem] gap-2 border-b bg-muted/30 px-3 py-1.5 text-xs text-muted-foreground">
                    <span>Scope</span>
                    <span className="text-center">R</span>
                    <span className="text-center">W</span>
                  </div>
                  {(capabilities?.permissions ?? []).map((row) => (
                    <div
                      key={row.scope}
                      className="grid grid-cols-[1fr_3rem_3rem] gap-2 border-b px-3 py-2 last:border-b-0"
                    >
                      <span className="truncate">{formatScopeLabel(row.scope)}</span>
                      <PermissionCell status={row.read} />
                      <PermissionCell
                        status={row.write === "unknown" ? "unknown" : row.write}
                      />
                    </div>
                  ))}
                </div>
              )}
              <p className="text-xs text-muted-foreground">
                Inferred from API tests — not the Falcon console scope list.
              </p>
            </section>

            {(capabilities?.capabilities?.length ?? 0) > 0 ? (
              <section className="space-y-2">
                <h3 className="text-sm font-medium">Features</h3>
                <ul className="space-y-1.5 text-sm">
                  {(capabilities?.capabilities ?? []).map((cap) => (
                    <li key={cap.id} className="flex items-center gap-2">
                      {cap.available ? (
                        <CheckCircle2 className="size-4 shrink-0 text-primary" />
                      ) : (
                        <XCircle className="size-4 shrink-0 text-muted-foreground" />
                      )}
                      <span className={cap.available ? "" : "text-muted-foreground"}>
                        {cap.label}
                      </span>
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}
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
          Sync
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

function FalconIntegrationSetupPanel({
  basePath,
  status,
  loading,
  onBack,
  onSaved,
  onSyncComplete,
  onIntegrationChange,
}: {
  basePath: string;
  status: FalconIntegrationStatus | null;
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
  const [detectedRegionNote, setDetectedRegionNote] = useState<string | null>(null);

  const [apiRegion, setApiRegion] = useState<FalconRegionCode>("us-1");
  const [apiBaseUrl, setApiBaseUrl] = useState("https://api.crowdstrike.com");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");

  const configured = Boolean(status?.configured);

  useEffect(() => {
    if (status?.configured) {
      const region = (status.api_region as FalconRegionCode | undefined) ||
        regionFromBaseUrl(status.api_base_url);
      setApiRegion(region);
      setApiBaseUrl(status.api_base_url || "");
      setClientId("");
      setClientSecret("");
      setDetectedRegionNote(null);
    }
  }, [status]);

  useEffect(() => {
    setTestedFingerprint(null);
  }, [basePath]);

  const credentialFingerprint = useMemo(
    () =>
      falconCredentialFingerprint(
        configured,
        apiRegion,
        apiBaseUrl,
        clientId,
        clientSecret
      ),
    [configured, apiRegion, apiBaseUrl, clientId, clientSecret]
  );

  const savedRegion =
    (status?.api_region as FalconRegionCode | undefined) ||
    regionFromBaseUrl(status?.api_base_url);

  const noCredentialChanges =
    configured &&
    apiRegion === savedRegion &&
    (apiRegion !== "custom" ||
      apiBaseUrl.trim() === (status?.api_base_url || "").trim()) &&
    !clientId.trim() &&
    !clientSecret.trim();

  const testPassedForCurrentInput =
    testedFingerprint !== null && testedFingerprint === credentialFingerprint;

  const saveDisabled = loading || saving || (!noCredentialChanges && !testPassedForCurrentInput);

  const consoleApiClientsUrl = useMemo(
    () => falconApiClientsConsoleUrl(apiRegion, apiBaseUrl),
    [apiRegion, apiBaseUrl]
  );

  const applyDetectedRegion = (data: {
    api_region?: string;
    api_base_url?: string;
    region_switched?: boolean;
    region_label?: string;
  }) => {
    if (!data.api_region && !data.api_base_url) return;
    const nextRegion = (data.api_region as FalconRegionCode | undefined) ||
      regionFromBaseUrl(data.api_base_url);
    if (data.api_base_url) {
      setApiBaseUrl(data.api_base_url);
    } else {
      const opt = FALCON_REGION_OPTIONS.find((o) => o.value === nextRegion);
      if (opt?.url) setApiBaseUrl(opt.url);
    }
    setApiRegion(nextRegion);
    if (data.region_switched) {
      setDetectedRegionNote(
        `Detected Falcon cloud ${data.region_label || labelForRegion(nextRegion)}.`
      );
    }
  };

  const buildCredentialBody = (): Record<string, string> | null => {
    const trimmedId = clientId.trim();
    const secretTrim = clientSecret.trim();
    if (apiRegion === "custom" && !apiBaseUrl.trim()) {
      toast({
        title: "Missing custom API base URL",
        description: "Enter an https Falcon API URL on a crowdstrike.com or .mil domain.",
        variant: "destructive",
      });
      return null;
    }
    const body: Record<string, string> = { api_region: apiRegion };
    if (apiRegion === "custom") {
      body.api_base_url = apiBaseUrl.trim();
    } else {
      const opt = FALCON_REGION_OPTIONS.find((o) => o.value === apiRegion);
      if (opt?.url) body.api_base_url = opt.url;
    }
    if (trimmedId) body.client_id = trimmedId;
    if (secretTrim) body.client_secret = secretTrim;
    return body;
  };

  const handleTestConnection = async () => {
    const trimmedId = clientId.trim();
    const secretTrim = clientSecret.trim();

    if (!configured) {
      if (!trimmedId || !secretTrim) {
        toast({
          title: "Credentials required",
          description: "Enter client ID and secret to test the connection.",
          variant: "destructive",
        });
        return;
      }
    }

    const body = buildCredentialBody();
    if (!body) return;

    setTestingConnection(true);
    try {
      const res = await apiFetch(`${basePath}/test/`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{
        ok?: boolean;
        error?: string;
        detail?: string;
        api_region?: string;
        api_base_url?: string;
        region_switched?: boolean;
        region_label?: string;
      }>(text);
      if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Connection test failed")
        );
      }
      applyDetectedRegion(parsed.data);
      const nextFingerprint = falconCredentialFingerprint(
        configured,
        (parsed.data.api_region as FalconRegionCode | undefined) || apiRegion,
        parsed.data.api_base_url || apiBaseUrl,
        clientId,
        clientSecret
      );
      setTestedFingerprint(nextFingerprint);
      toast({
        title: parsed.data.region_switched ? "Connection OK — region updated" : "Connection OK",
        description:
          parsed.data.detail ??
          "OAuth and Hosts API succeeded. Nothing was saved yet—you can save when ready.",
      });
    } catch (e) {
      toast({
        title: "Connection test failed",
        description:
          e instanceof Error ? e.message : "Could not reach CrowdStrike with these credentials.",
        variant: "destructive",
      });
    } finally {
      setTestingConnection(false);
    }
  };

  const handleSave = async () => {
    const trimmedId = clientId.trim();
    const secretTrim = clientSecret.trim();

    if (!configured && (!trimmedId || !secretTrim)) {
      toast({
        title: "Credentials required",
        description: "Enter client ID and secret when connecting for the first time.",
        variant: "destructive",
      });
      return;
    }

    const body = buildCredentialBody();
    if (!body) return;

    setSaving(true);
    try {
      const res = await apiFetch(basePath, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<FalconIntegrationStatus>(text);
      if (!res.ok || !parsed.parseOk) {
        throw new Error(messageFromFailedApiResponse(res.status, text, parsed, "Save failed"));
      }
      applyDetectedRegion(parsed.data);
      setClientSecret("");
      const savedRegionCode =
        (parsed.data.api_region as FalconRegionCode | undefined) || apiRegion;
      const savedUrl = parsed.data.api_base_url || apiBaseUrl;
      setTestedFingerprint(
        falconCredentialFingerprint(true, savedRegionCode, savedUrl, "", "")
      );
      toast({
        title: "Saved",
        description: parsed.data.host_sync_queued
          ? "Credentials saved. Host inventory is syncing in the background."
          : "Credentials stored and verified.",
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
      const parsed = parseApiResponseBody<{ ok?: boolean; error?: string; detail?: string }>(text);
      if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Verification failed")
        );
      }
      toast({
        title: "Hosts API access OK",
        description: parsed.data.detail ?? "Saved API client can query devices.",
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
      const res = await apiFetch(basePath, { method: "DELETE" });
      if (!res.ok && res.status !== 204) {
        throw new Error("Disconnect failed");
      }
      toast({
        title: "Disconnected",
        description: "CrowdStrike credentials were removed.",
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
          {configured ? "Edit CrowdStrike Falcon credentials" : "Connect CrowdStrike Falcon"}
        </DialogTitle>
        <DialogDescription>
          {configured
            ? "Update API client credentials. Test before saving changes."
            : "Connect using an API client (Client ID and secret) from the Falcon console."}
        </DialogDescription>
      </DialogHeader>

      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-6 py-4">
          <Alert className="border-primary/30 bg-muted/40">
            <Info />
            <AlertTitle className="text-sm">Set up in the Falcon console</AlertTitle>
            <AlertDescription className="mt-2 text-xs">
              <p>
                Create an API client with <strong>Hosts — Read</strong> for host inventory sync. For{" "}
                <strong>Acquire</strong>, also enable <strong>Real Time Response — Read</strong> and{" "}
                <strong>Write</strong>.
              </p>
              {consoleApiClientsUrl ? (
                <p className="mt-2">
                  <a
                    href={consoleApiClientsUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-medium text-foreground underline underline-offset-2 hover:text-primary"
                  >
                    Open API clients and keys
                  </a>{" "}
                  for the selected Falcon cloud.
                </p>
              ) : null}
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
                <Label htmlFor="falcon-dlg-api-region">Falcon cloud region</Label>
                <Select
                  value={apiRegion}
                  onValueChange={(value) => {
                    const next = value as FalconRegionCode;
                    setApiRegion(next);
                    setDetectedRegionNote(null);
                    const opt = FALCON_REGION_OPTIONS.find((o) => o.value === next);
                    if (opt?.url) {
                      setApiBaseUrl(opt.url);
                    }
                  }}
                >
                  <SelectTrigger id="falcon-dlg-api-region" className="w-full">
                    <SelectValue placeholder="Select Falcon cloud" />
                  </SelectTrigger>
                  <SelectContent>
                    {FALCON_REGION_OPTIONS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.value === "custom"
                          ? opt.label
                          : `${opt.label} (${opt.url.replace(/^https:\/\//, "")})`}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">
                  Test connection will auto-detect the correct cloud if Falcon redirects.
                </p>
              </div>
              {apiRegion === "custom" ? (
                <div className="flex flex-col gap-2">
                  <Label htmlFor="falcon-dlg-api-base-url">Custom API base URL</Label>
                  <Input
                    id="falcon-dlg-api-base-url"
                    className="font-mono"
                    placeholder="https://api.us-3.crowdstrike.com"
                    value={apiBaseUrl}
                    onChange={(e) => {
                      setApiBaseUrl(e.target.value);
                      setDetectedRegionNote(null);
                    }}
                    autoComplete="off"
                  />
                </div>
              ) : null}
              {detectedRegionNote ? (
                <Alert className="border-primary/30 bg-muted/40 py-2">
                  <BadgeCheck />
                  <AlertDescription className="text-xs">{detectedRegionNote}</AlertDescription>
                </Alert>
              ) : null}
              <div className="flex flex-col gap-2">
                <Label htmlFor="falcon-dlg-client-id">Client ID</Label>
                <Input
                  id="falcon-dlg-client-id"
                  value={clientId}
                  onChange={(e) => setClientId(e.target.value)}
                  placeholder={configured ? "Enter only to replace" : ""}
                  autoComplete="off"
                />
                {configured && status?.client_id_masked ? (
                  <p className="text-xs text-muted-foreground">
                    Current: {status.client_id_masked}
                  </p>
                ) : null}
              </div>
              <div className="flex flex-col gap-2">
                <Label htmlFor="falcon-dlg-client-secret">Client secret</Label>
                <Input
                  id="falcon-dlg-client-secret"
                  type="password"
                  value={clientSecret}
                  onChange={(e) => setClientSecret(e.target.value)}
                  placeholder={
                    configured ? "Leave blank to keep existing" : "From Falcon API client"
                  }
                  autoComplete="new-password"
                />
              </div>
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
