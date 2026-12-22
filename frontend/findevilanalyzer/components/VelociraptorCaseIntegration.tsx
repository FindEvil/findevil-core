"use client";

import { useCallback, useEffect, useRef, useState, type DragEvent } from "react";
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
import { Textarea } from "@/components/ui/textarea";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Separator } from "@/components/ui/separator";
import {
  Loader2,
  Unplug,
  Info,
  BadgeCheck,
  Pencil,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  ExternalLink,
  RefreshCw,
  Download,
} from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import { fetchCurrentUserShared } from "@/lib/shared-api-cache";
import {
  messageFromFailedApiResponse,
  parseApiResponseBody,
} from "@/lib/api-errors";
import { cn } from "@/lib/utils";
import {
  API_CLIENT_YAML_MULTI,
  API_CLIENT_YAML_TOO_LARGE,
  utf8ByteLength,
  validateApiClientFile,
  validateApiClientYamlText,
} from "@/lib/velociraptor-api-client-file";
import { docsRepoBlobUrl } from "@/lib/docs-repo";
import { IntegrationProviderCard } from "@/components/IntegrationProviderCard";
import { VelociraptorLogo } from "@/components/SecurityToolLogos";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

/** Official Velociraptor docs for creating an API client configuration. */
export const VELOCIRAPTOR_API_CLIENT_DOCS_URL =
  "https://docs.velociraptor.app/docs/server_automation/server_api/#creating-an-api-client-configuration";

/** Admin setup doc in this engineering repository (swap via docs-repo on Core export). */
export const VELOCIRAPTOR_ADMIN_DOC_URL = docsRepoBlobUrl(
  "docs/velociraptor-integration.md"
);

/** Short CLI example shown in-app (S4). */
export const VELOCIRAPTOR_API_CLIENT_CLI =
  "velociraptor config api_client --name findevil --role reader,api";

const DEFAULT_MAX_FILE_GIB = 4;
const DEFAULT_MAX_COLLECTION_GIB = 20;

export interface VelociraptorLimits {
  max_file_gib: number;
  max_collection_gib: number;
  max_file_bytes?: number;
  max_collection_bytes?: number;
}

export interface VelociraptorIntegrationStatus {
  configured: boolean;
  server_address?: string;
  api_port?: number;
  velociraptor_org_id?: string;
  api_client_name?: string;
  client_cert_not_after?: string | null;
  connected_at?: string | null;
  last_sync_at?: string | null;
  last_alerts_sync_at?: string | null;
  last_error?: string;
  retries_paused?: boolean;
  updated_at?: string;
  yaml_saved?: boolean;
  delete_keeps_evidence?: boolean;
  delete_confirmation_message?: string;
  limits?: VelociraptorLimits;
}

export interface VelociraptorFeatureRow {
  id: string;
  label: string;
  readable?: boolean;
  available?: boolean;
  message?: string;
  reason?: string | null;
}

export interface VelociraptorCapabilitiesPayload {
  ok?: boolean;
  connected_at?: string | null;
  last_sync_at?: string | null;
  last_error?: string;
  retries_paused?: boolean;
  server_address?: string;
  api_port?: number;
  api_client_name?: string;
  server_version?: string;
  server_name?: string;
  hosts_synced_count?: number;
  alerts_imported_count?: number;
  last_alerts_sync_at?: string | null;
  features?: VelociraptorFeatureRow[];
  capabilities?: VelociraptorFeatureRow[];
  limitations?: string[];
  /** true | false | "unknown" — whether the API client can start collections */
  start_collections?: boolean | "unknown";
  probed_at?: string | null;
  cached?: boolean;
  probe_error?: string;
  client_cert_expires_soon?: boolean;
  client_cert_not_after?: string | null;
}

/** Plain upgrade copy when start_collections is false (matches backend). */
export function velociraptorReadOnlyKeyMessage(apiClientName?: string): string {
  const name = (apiClientName || "").trim() || "<api-client-name>";
  return (
    `Your Velociraptor API client is read-only. Starting collections needs the investigator and api roles. ` +
    `On the Velociraptor server run: velociraptor --config server.config.yaml acl grant ${name} ` +
    `--role investigator,api — then restart the Velociraptor server and press Re-check permissions. ` +
    `(This replaces that user's current roles, so keep api in the list. Your key file stays the same.) ` +
    `Alternatively, generate a new key with --role investigator,api and use Replace.`
  );
}

export interface VelociraptorAgentRow {
  client_id: string;
  hostname: string;
  os: string;
  os_token?: string;
  last_seen_at?: string | null;
  recently_seen: boolean;
  labels: string[];
  system_id: number | null;
  system_name: string;
  last_sync_at?: string | null;
}

export interface VelociraptorAgentsPayload {
  agents: VelociraptorAgentRow[];
  count: number;
  last_sync_at?: string | null;
  empty: boolean;
  empty_message: string;
  recently_seen_seconds?: number;
}

export interface VelociraptorAlertRow {
  id: number;
  timestamp_utc: string;
  timestamp: string;
  name: string;
  client_id: string;
  system_id: number | null;
  system_name: string | null;
  artifact: string;
  event_data: Record<string, unknown>;
  event_data_truncated: boolean;
  actioned: boolean;
  flow_id: string;
}

export interface VelociraptorAlertsPayload {
  alerts: VelociraptorAlertRow[];
  count: number;
  total: number;
  last_alerts_sync_at?: string | null;
  empty: boolean;
  empty_message: string;
  filter_systems: { id: number; name: string }[];
}

export interface VelociraptorCollectionRow {
  flow_id: string;
  client_id: string;
  system_id: number;
  artifacts: string[];
  creator: string;
  state: string;
  created_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  upload_count: number;
  upload_bytes: number;
  import_disabled: boolean;
  import_disabled_reason: string;
}

export interface VelociraptorCollectionsPayload {
  system_id: number;
  system_name: string;
  client_id: string;
  collections: VelociraptorCollectionRow[];
  count: number;
  empty: boolean;
  empty_message: string;
  max_file_bytes?: number;
  max_collection_bytes?: number;
  storage?: {
    kind?: string;
    notice?: string;
    local_only?: boolean;
  };
}

function formatBytes(n: number | null | undefined): string {
  const value = Number(n || 0);
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  if (value < 1024 ** 3) return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(value / 1024 ** 3).toFixed(1)} GiB`;
}

export interface VelociraptorTestResult {
  ok?: boolean;
  detail?: string;
  error?: string;
  error_kind?: string;
  server_version?: string;
  server_name?: string;
  features?: VelociraptorFeatureRow[];
  prefill_host?: string | null;
  prefill_port?: number | null;
  dialed_host?: string;
  dialed_port?: number;
  client_cert_expires_soon?: boolean;
  client_cert_not_after?: string | null;
  persisted?: boolean;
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

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** Alerts view shows wall-clock time in UTC (AC 27). */
function formatUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  const yyyy = date.getUTCFullYear();
  const mm = String(date.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(date.getUTCDate()).padStart(2, "0");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mi = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${mi}:${ss} UTC`;
}

function formatAlertDetails(data: Record<string, unknown>, truncated: boolean): string {
  try {
    const text = JSON.stringify(data, null, 0);
    return truncated ? `${text} (truncated)` : text;
  } catch {
    return truncated ? "(truncated)" : "—";
  }
}

/** Escape untrusted client-reported text for plain text rendering contexts. */
function safeClientText(value: string | null | undefined): string {
  return (value || "").replace(/[\u0000-\u001f\u007f]/g, "").trim();
}

function formatServerTarget(host: string | undefined, port: number | undefined): string {
  if (!host) return "—";
  if (port == null) return host;
  return `${host}:${port}`;
}

function featureIsReadable(row: VelociraptorFeatureRow): boolean {
  if (typeof row.readable === "boolean") return row.readable;
  if (typeof row.available === "boolean") return row.available;
  return false;
}

function featureMessage(row: VelociraptorFeatureRow): string {
  return (row.message || row.reason || "").trim();
}

/** shadcn Card in the grid; whole card opens the integration dialog. */
export function VelociraptorCaseCard({
  caseId,
}: {
  caseId: string;
}) {
  const [dialogOpen, setDialogOpen] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [badgeLoading, setBadgeLoading] = useState(true);
  const [certExpiresSoon, setCertExpiresSoon] = useState(false);

  const refreshConfigured = useCallback(async () => {
    setBadgeLoading(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${caseId}/integrations/velociraptor/`
      );
      if (!res.ok) return;
      const data = (await res.json()) as VelociraptorIntegrationStatus & {
        client_cert_expires_soon?: boolean;
      };
      setConfigured(Boolean(data.configured));
      const notAfter = data.client_cert_not_after;
      if (notAfter) {
        const ms = new Date(notAfter).getTime() - Date.now();
        setCertExpiresSoon(ms > 0 && ms < 30 * 24 * 60 * 60 * 1000);
      } else {
        setCertExpiresSoon(false);
      }
    } catch {
      setConfigured(false);
      setCertExpiresSoon(false);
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
        name="Velociraptor"
        description="Open-source digital forensics and incident response"
        icon={VelociraptorLogo}
        status={
          badgeLoading ? "loading" : configured ? "configured" : "not_connected"
        }
        idleActionLabel="Connect"
        onAction={() => setDialogOpen(true)}
      />
      {configured && certExpiresSoon ? (
        <Alert variant="default" className="py-2">
          <AlertTriangle />
          <AlertTitle className="text-sm">Certificate expiry</AlertTitle>
          <AlertDescription className="text-xs">
            The API client certificate expires within 30 days. Ask Find Evil
            staff to replace the connection file.
          </AlertDescription>
        </Alert>
      ) : null}

      <VelociraptorIntegrationDialog
        caseId={caseId}
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        onIntegrationChange={refreshConfigured}
      />
    </div>
  );
}

export function VelociraptorIntegrationDialog({
  caseId,
  open,
  onOpenChange,
  onIntegrationChange,
}: {
  caseId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onIntegrationChange?: () => void | Promise<void>;
}) {
  const [viewMode, setViewMode] = useState<"status" | "setup">("setup");
  const [configured, setConfigured] = useState(false);
  const [status, setStatus] = useState<VelociraptorIntegrationStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(false);

  const basePath = `/api/organizations/${caseId}/integrations/velociraptor`;

  const loadStatus = useCallback(async () => {
    setLoadingStatus(true);
    try {
      const res = await apiFetch(`${basePath}/`);
      let data: VelociraptorIntegrationStatus;
      try {
        data = (await res.json()) as VelociraptorIntegrationStatus;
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
      <DialogContent
        className="flex max-h-[min(92vh,48rem)] w-[min(100%,42rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-2xl"
        onDragOver={(e) => {
          // While the dialog is open, prevent the browser from navigating to a
          // dropped file outside the API client drop zone.
          e.preventDefault();
        }}
        onDrop={(e) => {
          e.preventDefault();
        }}
      >
        {viewMode === "status" && configured ? (
          <VelociraptorIntegrationStatusPanel
            basePath={basePath}
            status={status}
            loadingStatus={loadingStatus}
            onEditCredentials={() => setViewMode("setup")}
            onDisconnect={() => {
              onOpenChange(false);
              void onIntegrationChange?.();
            }}
            onRefreshStatus={loadStatus}
          />
        ) : (
          <VelociraptorIntegrationSetupPanel
            basePath={basePath}
            status={status}
            loading={loadingStatus}
            onBack={configured ? () => setViewMode("status") : undefined}
            onSaved={handleConfiguredChange}
            onIntegrationChange={onIntegrationChange}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}

function VelociraptorHelpBox() {
  return (
    <Alert className="py-3">
      <Info />
      <AlertTitle className="text-sm">Create an API client</AlertTitle>
      <AlertDescription className="space-y-2 text-xs">
        <p>
          On your Velociraptor server, create an API client with the{" "}
          <span className="font-mono">reader,api</span> role for import, or{" "}
          <span className="font-mono">investigator,api</span> to start
          collections from Find Evil Core, then upload or paste the generated file here.
        </p>
        <pre className="overflow-x-auto rounded-md bg-muted px-2 py-1.5 font-mono text-[11px] leading-relaxed">
          {VELOCIRAPTOR_API_CLIENT_CLI}
        </pre>
        <p className="flex flex-wrap gap-x-3 gap-y-1">
          <a
            href={VELOCIRAPTOR_API_CLIENT_DOCS_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-primary underline-offset-2 hover:underline"
          >
            Creating an API client configuration
            <ExternalLink className="size-3" aria-hidden />
          </a>
          <a
            href={VELOCIRAPTOR_ADMIN_DOC_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-primary underline-offset-2 hover:underline"
          >
            Find Evil Core admin setup
            <ExternalLink className="size-3" aria-hidden />
          </a>
        </p>
      </AlertDescription>
    </Alert>
  );
}

function VelociraptorSizeLimitsSection({
  basePath,
  limits,
  isStaff,
  onUpdated,
}: {
  basePath: string;
  limits: VelociraptorLimits | undefined;
  isStaff: boolean;
  onUpdated: () => void | Promise<void>;
}) {
  const { toast } = useToast();
  const [fileGib, setFileGib] = useState(
    String(limits?.max_file_gib ?? DEFAULT_MAX_FILE_GIB)
  );
  const [collectionGib, setCollectionGib] = useState(
    String(limits?.max_collection_gib ?? DEFAULT_MAX_COLLECTION_GIB)
  );
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setFileGib(String(limits?.max_file_gib ?? DEFAULT_MAX_FILE_GIB));
    setCollectionGib(
      String(limits?.max_collection_gib ?? DEFAULT_MAX_COLLECTION_GIB)
    );
  }, [limits?.max_file_gib, limits?.max_collection_gib]);

  const handleSave = async () => {
    const maxFile = Number.parseInt(fileGib, 10);
    const maxCollection = Number.parseInt(collectionGib, 10);
    if (
      !Number.isFinite(maxFile) ||
      !Number.isFinite(maxCollection) ||
      maxFile < 1 ||
      maxCollection < 1
    ) {
      toast({
        title: "Invalid size limits",
        description: "Enter whole GiB values of at least 1.",
        variant: "destructive",
      });
      return;
    }
    setSaving(true);
    try {
      const res = await apiFetch(`${basePath}/limits/`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          max_file_gib: maxFile,
          max_collection_gib: maxCollection,
        }),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{ error?: string }>(text);
      if (!res.ok || !parsed.parseOk) {
        throw new Error(
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Could not update size limits"
          )
        );
      }
      toast({
        title: "Size limits updated",
        description: `Per-file ${maxFile} GiB · per-collection ${maxCollection} GiB`,
      });
      await onUpdated();
    } catch (e) {
      toast({
        title: "Could not update size limits",
        description: e instanceof Error ? e.message : "Try again.",
        variant: "destructive",
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-3" data-testid="velociraptor-size-limits">
      <div>
        <h3 className="text-sm font-medium">Size limits</h3>
        <p className="text-xs text-muted-foreground">
          Caps for importing raw files from existing collections (defaults{" "}
          {DEFAULT_MAX_FILE_GIB} GiB per file / {DEFAULT_MAX_COLLECTION_GIB} GiB
          per collection).
        </p>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div className="space-y-1.5">
          <Label htmlFor="vr-max-file-gib">Per-file (GiB)</Label>
          <Input
            id="vr-max-file-gib"
            type="number"
            min={1}
            step={1}
            value={fileGib}
            onChange={(e) => setFileGib(e.target.value)}
            readOnly={!isStaff}
            disabled={!isStaff || saving}
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="vr-max-collection-gib">Per-collection (GiB)</Label>
          <Input
            id="vr-max-collection-gib"
            type="number"
            min={1}
            step={1}
            value={collectionGib}
            onChange={(e) => setCollectionGib(e.target.value)}
            readOnly={!isStaff}
            disabled={!isStaff || saving}
          />
        </div>
      </div>
      {isStaff ? (
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => void handleSave()}
          disabled={saving}
        >
          {saving ? (
            <Loader2 className="animate-spin" data-icon="inline-start" />
          ) : null}
          Save limits
        </Button>
      ) : (
        <p className="text-xs text-muted-foreground">
          Only Find Evil staff can change these limits.
        </p>
      )}
    </div>
  );
}

function VelociraptorIntegrationStatusPanel({
  basePath,
  status,
  loadingStatus,
  onEditCredentials,
  onDisconnect,
  onRefreshStatus,
}: {
  basePath: string;
  status: VelociraptorIntegrationStatus | null;
  loadingStatus: boolean;
  onEditCredentials: () => void;
  onDisconnect: () => void;
  onRefreshStatus: () => Promise<void>;
}) {
  const { toast } = useToast();
  const [capabilities, setCapabilities] =
    useState<VelociraptorCapabilitiesPayload | null>(null);
  const [loadingCapabilities, setLoadingCapabilities] = useState(false);
  const [agentsPayload, setAgentsPayload] =
    useState<VelociraptorAgentsPayload | null>(null);
  const [loadingAgents, setLoadingAgents] = useState(false);
  const [alertsPayload, setAlertsPayload] =
    useState<VelociraptorAlertsPayload | null>(null);
  const [loadingAlerts, setLoadingAlerts] = useState(false);
  const [importingAlerts, setImportingAlerts] = useState(false);
  const [alertSystemFilter, setAlertSystemFilter] = useState<string>("all");
  const [collectionSystemId, setCollectionSystemId] = useState<string>("");
  const [collectionsPayload, setCollectionsPayload] =
    useState<VelociraptorCollectionsPayload | null>(null);
  const [loadingCollections, setLoadingCollections] = useState(false);
  const [importingFlowId, setImportingFlowId] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [recheckingPermissions, setRecheckingPermissions] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [isStaff, setIsStaff] = useState(false);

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

  const loadCapabilities = useCallback(async () => {
    setLoadingCapabilities(true);
    try {
      const res = await apiFetch(`${basePath}/capabilities/`);
      const text = await res.text();
      const parsed = parseApiResponseBody<VelociraptorCapabilitiesPayload>(text);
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
    }
  }, [basePath, toast]);

  const loadAgents = useCallback(async () => {
    setLoadingAgents(true);
    try {
      const res = await apiFetch(`${basePath}/agents/`);
      const text = await res.text();
      const parsed = parseApiResponseBody<VelociraptorAgentsPayload>(text);
      if (!res.ok || !parsed.parseOk) {
        throw new Error(
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Could not load agents"
          )
        );
      }
      setAgentsPayload(parsed.data);
    } catch (e) {
      toast({
        title: "Could not load agents",
        description: e instanceof Error ? e.message : "Try again.",
        variant: "destructive",
      });
    } finally {
      setLoadingAgents(false);
    }
  }, [basePath, toast]);

  const loadAlerts = useCallback(async () => {
    setLoadingAlerts(true);
    try {
      const qs =
        alertSystemFilter !== "all"
          ? `?system_id=${encodeURIComponent(alertSystemFilter)}`
          : "";
      const res = await apiFetch(`${basePath}/alerts${qs}`);
      const text = await res.text();
      const parsed = parseApiResponseBody<VelociraptorAlertsPayload>(text);
      if (!res.ok || !parsed.parseOk) {
        throw new Error(
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Could not load alerts"
          )
        );
      }
      setAlertsPayload(parsed.data);
    } catch (e) {
      toast({
        title: "Could not load alerts",
        description: e instanceof Error ? e.message : "Try again.",
        variant: "destructive",
      });
    } finally {
      setLoadingAlerts(false);
    }
  }, [alertSystemFilter, basePath, toast]);

  const loadCollections = useCallback(
    async (systemId: string) => {
      if (!systemId) {
        setCollectionsPayload(null);
        return;
      }
      setLoadingCollections(true);
      try {
        const res = await apiFetch(
          `${basePath}/systems/${systemId}/collections/`
        );
        const text = await res.text();
        const parsed = parseApiResponseBody<VelociraptorCollectionsPayload>(text);
        if (!res.ok || !parsed.parseOk) {
          throw new Error(
            messageFromFailedApiResponse(
              res.status,
              text,
              parsed,
              "Could not list collections"
            )
          );
        }
        setCollectionsPayload(parsed.data);
      } catch (e) {
        toast({
          title: "Could not list collections",
          description: e instanceof Error ? e.message : "Try again.",
          variant: "destructive",
        });
      } finally {
        setLoadingCollections(false);
      }
    },
    [basePath, toast]
  );

  useEffect(() => {
    void loadCapabilities();
    void loadAgents();
    void loadAlerts();
  }, [loadCapabilities, loadAgents, loadAlerts]);

  useEffect(() => {
    const agents = agentsPayload?.agents ?? [];
    const linked = agents.filter((agent) => agent.system_id != null);
    if (!collectionSystemId && linked.length === 1 && linked[0].system_id != null) {
      setCollectionSystemId(String(linked[0].system_id));
    }
  }, [agentsPayload, collectionSystemId]);

  const handleSyncAgents = async () => {
    setSyncing(true);
    try {
      const res = await apiFetch(`${basePath}/agents/sync/`, { method: "POST" });
      const text = await res.text();
      const parsed = parseApiResponseBody<{
        ok?: boolean;
        agent_sync_queued?: boolean;
        error?: string;
      }>(text);
      if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
        throw new Error(
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Agent sync failed"
          )
        );
      }
      toast({
        title: "Agent sync queued",
        description: "Velociraptor agents will refresh into Systems shortly.",
      });
      await onRefreshStatus();
      await loadCapabilities();
      // Brief pause so a fast worker can finish before refresh.
      await new Promise((r) => setTimeout(r, 800));
      await loadAgents();
    } catch (e) {
      toast({
        title: "Sync failed",
        description: e instanceof Error ? e.message : "Could not sync agents.",
        variant: "destructive",
      });
    } finally {
      setSyncing(false);
    }
  };

  const handleImportAlerts = async () => {
    setImportingAlerts(true);
    try {
      const res = await apiFetch(`${basePath}/alerts/import/`, { method: "POST" });
      const text = await res.text();
      const parsed = parseApiResponseBody<{
        ok?: boolean;
        alert_import_queued?: boolean;
        error?: string;
      }>(text);
      if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
        throw new Error(
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Alert import failed"
          )
        );
      }
      toast({
        title: "Alert import queued",
        description: "Velociraptor alerts will refresh shortly.",
      });
      await onRefreshStatus();
      await loadCapabilities();
      await new Promise((r) => setTimeout(r, 800));
      await loadAlerts();
    } catch (e) {
      toast({
        title: "Alert import failed",
        description: e instanceof Error ? e.message : "Try again.",
        variant: "destructive",
      });
    } finally {
      setImportingAlerts(false);
    }
  };

  const handleImportCollection = async (flowId: string) => {
    if (!collectionSystemId) return;
    setImportingFlowId(flowId);
    try {
      const res = await apiFetch(
        `${basePath}/systems/${collectionSystemId}/collections/${encodeURIComponent(flowId)}/import/`,
        { method: "POST" }
      );
      const text = await res.text();
      const parsed = parseApiResponseBody<{
        ok?: boolean;
        import_queued?: boolean;
        acquisition_job_id?: number;
        storage_notice?: string;
        error?: string;
      }>(text);
      if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
        throw new Error(
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Collection import failed"
          )
        );
      }
      toast({
        title: "Collection import queued",
        description:
          parsed.data.storage_notice ||
          "Raw files will land in the evidence bucket and parse shortly.",
      });
      await loadCollections(collectionSystemId);
    } catch (e) {
      toast({
        title: "Import failed",
        description:
          e instanceof Error ? e.message : "Could not import this collection.",
        variant: "destructive",
      });
    } finally {
      setImportingFlowId(null);
    }
  };

  const lastError = capabilities?.last_error ?? status?.last_error;
  const connectedOk =
    Boolean(status?.configured) &&
    !lastError &&
    !capabilities?.retries_paused;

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
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Verification failed"
          )
        );
      }
      toast({
        title: "Connection verified",
        description:
          parsed.data.detail ?? "Saved API client can reach the Velociraptor server.",
      });
      await onRefreshStatus();
      await loadCapabilities();
    } catch (e) {
      toast({
        title: "Verification failed",
        description: e instanceof Error ? e.message : "Could not verify access.",
        variant: "destructive",
      });
      await onRefreshStatus();
      await loadCapabilities();
    } finally {
      setVerifying(false);
    }
  };

  const handleRecheckPermissions = async () => {
    setRecheckingPermissions(true);
    try {
      const res = await apiFetch(`${basePath}/permissions/recheck/`, {
        method: "POST",
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{
        ok?: boolean;
        error?: string;
        start_collections?: boolean | "unknown";
      }>(text);
      if (res.status === 429) {
        throw new Error(
          "Re-check is limited to once per minute. Wait a moment and try again."
        );
      }
      if (!res.ok || !parsed.parseOk) {
        throw new Error(
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Could not re-check permissions"
          )
        );
      }
      const start = parsed.data.start_collections;
      toast({
        title: "Permissions re-checked",
        description:
          start === true
            ? "This API client can start collections."
            : start === false
              ? "This API client is read-only for starting collections."
              : "Could not determine start-collection rights yet.",
      });
      await loadCapabilities();
    } catch (e) {
      toast({
        title: "Re-check failed",
        description:
          e instanceof Error ? e.message : "Could not re-check permissions.",
        variant: "destructive",
      });
      await loadCapabilities();
    } finally {
      setRecheckingPermissions(false);
    }
  };

  const handleDisconnect = async () => {
    const confirmMessage =
      status?.delete_confirmation_message ||
      "Deleting this connection removes only the Velociraptor credentials and settings. Evidence is kept.";
    if (!window.confirm(confirmMessage)) return;

    setDisconnecting(true);
    try {
      const res = await apiFetch(`${basePath}/`, { method: "DELETE" });
      if (!res.ok && res.status !== 204) {
        const text = await res.text();
        const parsed = parseApiResponseBody<{ error?: string }>(text);
        throw new Error(
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Disconnect failed"
          )
        );
      }
      toast({
        title: "Disconnected",
        description:
          "Velociraptor credentials were removed. Imported evidence stays with the case.",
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
          <DialogTitle className="text-lg">Velociraptor</DialogTitle>
          {!loadingStatus && (
            <Badge variant={connectedOk ? "default" : "secondary"} className="text-xs">
              {connectedOk
                ? "Connected"
                : loadingCapabilities
                  ? "Checking…"
                  : "Issue"}
            </Badge>
          )}
        </div>
        <DialogDescription className="text-xs text-muted-foreground">
          Server{" "}
          <span className="font-mono">
            {formatServerTarget(status?.server_address, status?.api_port)}
          </span>
          {status?.api_client_name ? (
            <>
              {" "}
              · client{" "}
              <span className="font-mono">{status.api_client_name}</span>
            </>
          ) : null}
        </DialogDescription>
      </DialogHeader>

      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-6 pb-4">
        {lastError ? (
          <Alert variant="destructive" className="py-2">
            <AlertTriangle />
            <AlertTitle className="text-sm">Connection problem</AlertTitle>
            <AlertDescription className="text-xs">{lastError}</AlertDescription>
          </Alert>
        ) : null}

        <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-3">
          <div>
            <p className="text-muted-foreground">Connected</p>
            <p className="font-medium">
              {formatShortDate(status?.connected_at ?? capabilities?.connected_at)}
            </p>
          </div>
          <div>
            <p className="text-muted-foreground">Last sync</p>
            <p className="font-medium">
              {formatShortDate(
                agentsPayload?.last_sync_at ??
                  capabilities?.last_sync_at ??
                  status?.last_sync_at
              )}
            </p>
          </div>
          <div>
            <p className="text-muted-foreground">Agents</p>
            <p className="font-medium">
              {capabilities?.hosts_synced_count ?? agentsPayload?.count ?? "—"}
            </p>
          </div>
          <div>
            <p className="text-muted-foreground">Alerts</p>
            <p className="font-medium">
              {capabilities?.alerts_imported_count ?? alertsPayload?.total ?? "—"}
            </p>
          </div>
          <div>
            <p className="text-muted-foreground">Certificate expires</p>
            <p className="font-medium">
              {formatShortDate(status?.client_cert_not_after)}
            </p>
          </div>
          <div>
            <p className="text-muted-foreground">Server version</p>
            <p className="font-medium font-mono">
              {capabilities?.server_version || "—"}
            </p>
          </div>
          <div>
            <p className="text-muted-foreground">Org id</p>
            <p className="font-medium font-mono">
              {status?.velociraptor_org_id?.trim() || "default"}
            </p>
          </div>
        </div>

        <Separator />

        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-medium">Agents</h3>
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 px-2 text-xs"
              disabled={syncing || loadingAgents}
              onClick={() => void handleSyncAgents()}
            >
              {syncing ? (
                <Loader2 className="size-3.5 animate-spin" data-icon="inline-start" />
              ) : (
                <RefreshCw className="size-3.5" data-icon="inline-start" />
              )}
              Sync
            </Button>
          </div>
          {loadingAgents && !agentsPayload ? (
            <p className="text-xs text-muted-foreground">Loading agents…</p>
          ) : agentsPayload?.empty ? (
            <p className="text-xs text-muted-foreground">
              {agentsPayload.empty_message ||
                "No agents were found on this Velociraptor server."}
            </p>
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Hostname</TableHead>
                    <TableHead>OS</TableHead>
                    <TableHead>Last seen</TableHead>
                    <TableHead>Labels</TableHead>
                    <TableHead>System</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(agentsPayload?.agents ?? []).map((agent) => (
                    <TableRow key={agent.client_id}>
                      <TableCell className="font-mono text-xs">
                        {safeClientText(agent.hostname) || "—"}
                        {agent.recently_seen ? (
                          <span className="ml-2 text-[10px] font-sans text-emerald-700">
                            recently seen
                          </span>
                        ) : null}
                      </TableCell>
                      <TableCell className="text-xs">
                        {safeClientText(agent.os) || "Unknown"}
                      </TableCell>
                      <TableCell className="text-xs whitespace-nowrap">
                        {formatDateTime(agent.last_seen_at)}
                      </TableCell>
                      <TableCell className="text-xs">
                        {agent.labels.length
                          ? agent.labels.map((label) => safeClientText(label)).join(", ")
                          : "—"}
                      </TableCell>
                      <TableCell className="text-xs">
                        {safeClientText(agent.system_name) || "—"}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          <p className="text-[11px] text-muted-foreground">
            Hostnames and labels are client-reported. Last sync:{" "}
            {formatDateTime(
              agentsPayload?.last_sync_at ??
                capabilities?.last_sync_at ??
                status?.last_sync_at
            )}
            .
          </p>
        </div>

        <Separator />

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-medium">Alerts</h3>
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={alertSystemFilter}
                onValueChange={(value) => setAlertSystemFilter(value)}
              >
                <SelectTrigger className="h-7 w-[160px] text-xs">
                  <SelectValue placeholder="All systems" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All systems</SelectItem>
                  {(alertsPayload?.filter_systems ?? []).map((sys) => (
                    <SelectItem key={sys.id} value={String(sys.id)}>
                      {safeClientText(sys.name)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 px-2 text-xs"
                disabled={importingAlerts || loadingAlerts}
                onClick={() => void handleImportAlerts()}
              >
                {importingAlerts ? (
                  <Loader2 className="size-3.5 animate-spin" data-icon="inline-start" />
                ) : (
                  <RefreshCw className="size-3.5" data-icon="inline-start" />
                )}
                Import
              </Button>
            </div>
          </div>
          <p className="text-[11px] text-muted-foreground">
            Alert text is untrusted client or server data. Times are UTC. Last import:{" "}
            {formatDateTime(
              alertsPayload?.last_alerts_sync_at ??
                capabilities?.last_alerts_sync_at ??
                status?.last_alerts_sync_at
            )}
            .
          </p>
          {loadingAlerts && !alertsPayload ? (
            <p className="text-xs text-muted-foreground">Loading alerts…</p>
          ) : alertsPayload?.empty ? (
            <p className="text-xs text-muted-foreground">
              {alertsPayload.empty_message ||
                "No alerts yet. Velociraptor only records alerts when an artifact calls alert()."}
            </p>
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Time (UTC)</TableHead>
                    <TableHead>Name</TableHead>
                    <TableHead>Client / System</TableHead>
                    <TableHead>Artifact</TableHead>
                    <TableHead>Details</TableHead>
                    <TableHead>Actioned</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(alertsPayload?.alerts ?? []).map((alert) => (
                    <TableRow key={alert.id}>
                      <TableCell className="whitespace-nowrap font-mono text-xs">
                        {formatUtcTimestamp(alert.timestamp)}
                      </TableCell>
                      <TableCell className="text-xs">
                        {safeClientText(alert.name)}
                      </TableCell>
                      <TableCell className="text-xs">
                        <span className="font-mono">
                          {safeClientText(alert.client_id) || "server"}
                        </span>
                        {alert.system_name ? (
                          <span className="block text-muted-foreground">
                            {safeClientText(alert.system_name)}
                          </span>
                        ) : null}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {safeClientText(alert.artifact) || "—"}
                      </TableCell>
                      <TableCell className="max-w-[220px] font-mono text-[10px] break-all">
                        {safeClientText(
                          formatAlertDetails(alert.event_data, alert.event_data_truncated)
                        )}
                      </TableCell>
                      <TableCell className="text-xs">
                        {alert.actioned ? "Yes" : "No"}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </div>

        <Separator />

        <div className="space-y-2" data-testid="velociraptor-collections">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-medium">Existing collections</h3>
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={collectionSystemId || undefined}
                onValueChange={(value) => {
                  setCollectionSystemId(value);
                  setCollectionsPayload(null);
                }}
              >
                <SelectTrigger
                  className="h-7 w-[180px] text-xs"
                  aria-label="Collection system"
                >
                  <SelectValue placeholder="Select a system" />
                </SelectTrigger>
                <SelectContent>
                  {(agentsPayload?.agents ?? [])
                    .filter((agent) => agent.system_id != null)
                    .map((agent) => (
                      <SelectItem
                        key={agent.system_id}
                        value={String(agent.system_id)}
                      >
                        {safeClientText(agent.system_name || agent.hostname)}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 px-2 text-xs"
                disabled={!collectionSystemId || loadingCollections}
                onClick={() => void loadCollections(collectionSystemId)}
              >
                {loadingCollections ? (
                  <Loader2 className="size-3.5 animate-spin" data-icon="inline-start" />
                ) : (
                  <RefreshCw className="size-3.5" data-icon="inline-start" />
                )}
                List collections
              </Button>
            </div>
          </div>
          <p className="text-[11px] text-muted-foreground">
            Import raw files for one System at a time. Collections over the
            organization size limit cannot be imported until an admin raises it.
          </p>
          {collectionsPayload?.storage?.notice ? (
            <Alert className="py-2">
              <Info />
              <AlertTitle className="text-sm">Evidence destination</AlertTitle>
              <AlertDescription className="text-xs">
                {collectionsPayload.storage.notice}
              </AlertDescription>
            </Alert>
          ) : null}
          {!collectionSystemId ? (
            <p className="text-xs text-muted-foreground">
              Select a System, then list its finished collections.
            </p>
          ) : loadingCollections && !collectionsPayload ? (
            <p className="text-xs text-muted-foreground">Loading collections…</p>
          ) : collectionsPayload?.empty ? (
            <p className="text-xs text-muted-foreground">
              {collectionsPayload.empty_message ||
                "No finished collections with uploads were found for this system."}
            </p>
          ) : collectionsPayload ? (
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Artifacts</TableHead>
                    <TableHead>Creator</TableHead>
                    <TableHead>Finished</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead>Uploads</TableHead>
                    <TableHead>Size</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {collectionsPayload.collections.map((row) => (
                    <TableRow key={row.flow_id}>
                      <TableCell className="font-mono text-xs">
                        {row.artifacts.length
                          ? row.artifacts.map((name) => safeClientText(name)).join(", ")
                          : "—"}
                      </TableCell>
                      <TableCell className="text-xs">
                        {safeClientText(row.creator) || "—"}
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs">
                        {formatUtcTimestamp(row.finished_at || row.created_at)}
                      </TableCell>
                      <TableCell className="text-xs">{safeClientText(row.state)}</TableCell>
                      <TableCell className="text-xs">{row.upload_count}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {formatBytes(row.upload_bytes)}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          className="h-7 px-2 text-xs"
                          disabled={
                            row.import_disabled || importingFlowId === row.flow_id
                          }
                          title={row.import_disabled_reason || "Import raw files"}
                          onClick={() => void handleImportCollection(row.flow_id)}
                        >
                          {importingFlowId === row.flow_id ? (
                            <Loader2
                              className="size-3.5 animate-spin"
                              data-icon="inline-start"
                            />
                          ) : (
                            <Download className="size-3.5" data-icon="inline-start" />
                          )}
                          Import collection
                        </Button>
                        {row.import_disabled && row.import_disabled_reason ? (
                          <p className="mt-1 max-w-[220px] text-[10px] text-muted-foreground">
                            {row.import_disabled_reason}
                          </p>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          ) : null}
        </div>

        <Separator />

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-medium">Capabilities</h3>
            <Button
              size="sm"
              variant="outline"
              onClick={() => void handleRecheckPermissions()}
              disabled={recheckingPermissions}
              data-testid="vr-recheck-permissions"
            >
              {recheckingPermissions ? (
                <Loader2 className="animate-spin" data-icon="inline-start" />
              ) : null}
              Re-check permissions
            </Button>
          </div>
          {capabilities?.start_collections === false ? (
            <Alert variant="destructive" data-testid="vr-readonly-key-error">
              <AlertDescription className="text-xs whitespace-pre-wrap">
                {featureMessage(
                  features.find((f) => f.id === "start_collections") ?? {
                    id: "start_collections",
                    label: "Start collections",
                    message: velociraptorReadOnlyKeyMessage(
                      capabilities?.api_client_name ?? status?.api_client_name
                    ),
                  }
                ) ||
                  velociraptorReadOnlyKeyMessage(
                    capabilities?.api_client_name ?? status?.api_client_name
                  )}
              </AlertDescription>
            </Alert>
          ) : null}
          {loadingCapabilities && !capabilities ? (
            <p className="text-xs text-muted-foreground">Loading…</p>
          ) : features.length === 0 ? (
            <p className="text-xs text-muted-foreground">
              No capability snapshot yet. Verify the connection to refresh.
            </p>
          ) : (
            <ul className="space-y-1.5">
              {features.map((row) => {
                const ok = featureIsReadable(row);
                const msg = featureMessage(row);
                return (
                  <li
                    key={row.id}
                    className="flex items-start gap-2 text-xs"
                  >
                    {ok ? (
                      <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-emerald-600" />
                    ) : (
                      <XCircle className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
                    )}
                    <span>
                      <span className="font-medium">{row.label}</span>
                      {!ok && msg ? (
                        <span className="block text-muted-foreground">{msg}</span>
                      ) : null}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <Separator />

        <VelociraptorSizeLimitsSection
          basePath={basePath}
          limits={status?.limits}
          isStaff={isStaff}
          onUpdated={onRefreshStatus}
        />
      </div>

      <DialogFooter className="shrink-0 flex-wrap gap-2 border-t px-6 py-4 sm:justify-between">
        <Button
          size="sm"
          variant="outline"
          onClick={() => void handleVerify()}
          disabled={verifying}
        >
          {verifying ? (
            <Loader2 className="animate-spin" data-icon="inline-start" />
          ) : (
            <BadgeCheck data-icon="inline-start" />
          )}
          Verify
        </Button>
        <div className="flex flex-wrap gap-2">
          {isStaff ? (
            <Button size="sm" variant="outline" onClick={onEditCredentials}>
              <Pencil data-icon="inline-start" />
              Replace
            </Button>
          ) : null}
          {isStaff ? (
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
          ) : (
            <p className="self-center text-xs text-muted-foreground">
              Ask Find Evil staff to replace or remove this connection.
            </p>
          )}
        </div>
      </DialogFooter>
    </>
  );
}

function VelociraptorIntegrationSetupPanel({
  basePath,
  status,
  loading,
  onBack,
  onSaved,
  onIntegrationChange,
}: {
  basePath: string;
  status: VelociraptorIntegrationStatus | null;
  loading: boolean;
  onBack?: () => void;
  onSaved: () => void | Promise<void>;
  onIntegrationChange?: () => void | Promise<void>;
}) {
  const { toast } = useToast();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [connecting, setConnecting] = useState(false);
  const [isStaff, setIsStaff] = useState(false);
  const [yamlText, setYamlText] = useState("");
  const [fileName, setFileName] = useState<string | null>(null);
  const [orgId, setOrgId] = useState("");
  const [overrideHost, setOverrideHost] = useState("");
  const [overridePort, setOverridePort] = useState("");
  const [lastDialed, setLastDialed] = useState<string | null>(null);
  const [connectError, setConnectError] = useState<string | null>(null);
  const [fileFieldError, setFileFieldError] = useState<string | null>(null);
  const [fileStatusMessage, setFileStatusMessage] = useState<string | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);
  const dragDepthRef = useRef(0);

  const configured = Boolean(status?.configured);
  const zoneDisabled = connecting || loading;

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
      setOrgId(status.velociraptor_org_id || "");
      setOverrideHost(status.server_address || "");
      setOverridePort(
        status.api_port != null ? String(status.api_port) : ""
      );
      setYamlText("");
      setFileName(null);
      setLastDialed(
        formatServerTarget(status.server_address, status.api_port)
      );
      setConnectError(null);
      setFileFieldError(null);
      setFileStatusMessage(null);
      setIsDragOver(false);
      dragDepthRef.current = 0;
    } else {
      setOrgId("");
      setOverrideHost("");
      setOverridePort("");
      setYamlText("");
      setFileName(null);
      setLastDialed(null);
      setConnectError(null);
      setFileFieldError(null);
      setFileStatusMessage(null);
      setIsDragOver(false);
      dragDepthRef.current = 0;
    }
  }, [status]);

  const hasYaml = yamlText.trim().length > 0;
  const pasteOverLimit =
    yamlText.length > 0 && utf8ByteLength(yamlText) > 64 * 1024;
  const yamlTextBlocksConnect =
    hasYaml && !validateApiClientYamlText(yamlText).ok;

  const resetFileInputValue = useCallback(() => {
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  }, []);

  const buildBody = useCallback((): FormData => {
    const fd = new FormData();
    fd.append("api_client_yaml", yamlText);
    if (orgId.trim()) {
      fd.append("velociraptor_org_id", orgId.trim());
    }
    // Staff replace may override dial target; first connect leaves these blank
    // so the file's api_connection_string drives host/port (simple onboarding).
    if (configured && isStaff) {
      if (overrideHost.trim()) {
        fd.append("server_address", overrideHost.trim());
      }
      if (overridePort.trim()) {
        fd.append("api_port", overridePort.trim());
      }
    }
    return fd;
  }, [yamlText, orgId, configured, isStaff, overrideHost, overridePort]);

  /** Shared click + drop path: same checks, same order. */
  const handleFileChange = async (file: File | null) => {
    setConnectError(null);
    setFileStatusMessage(null);
    if (!file) {
      setFileName(null);
      resetFileInputValue();
      return;
    }
    const result = await validateApiClientFile(file);
    resetFileInputValue();
    if (!result.ok) {
      // Rejected file must not replace a previously loaded good file.
      setFileFieldError(result.error);
      toast({
        title: "Could not use file",
        description: result.error,
        variant: "destructive",
      });
      return;
    }
    setFileFieldError(null);
    setYamlText(result.text);
    setFileName(file.name);
    setLastDialed(null);
    setFileStatusMessage(
      `Loaded ${file.name} in the browser (contents are never echoed back).`
    );
  };

  const clearDragOver = useCallback(() => {
    dragDepthRef.current = 0;
    setIsDragOver(false);
  }, []);

  const onZoneDragEnter = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (zoneDisabled) return;
    dragDepthRef.current += 1;
    setIsDragOver(true);
  };

  const onZoneDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (zoneDisabled) return;
    e.dataTransfer.dropEffect = "copy";
  };

  const onZoneDragLeave = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) {
      setIsDragOver(false);
    }
  };

  const onZoneDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    clearDragOver();
    if (zoneDisabled) return;
    const files = e.dataTransfer.files;
    if (!files || files.length === 0) {
      return;
    }
    if (files.length > 1) {
      setFileFieldError(API_CLIENT_YAML_MULTI);
      setFileStatusMessage(null);
      setConnectError(null);
      return;
    }
    void handleFileChange(files[0] ?? null);
  };

  const handlePasteChange = (value: string) => {
    setYamlText(value);
    setFileName(null);
    setConnectError(null);
    setLastDialed(null);
    setFileStatusMessage(null);
    if (!value.trim()) {
      setFileFieldError(null);
      return;
    }
    if (utf8ByteLength(value) > 64 * 1024) {
      // Keep oversized paste visible for editing; block Connect.
      setFileFieldError(API_CLIENT_YAML_TOO_LARGE);
      return;
    }
    const result = validateApiClientYamlText(value);
    if (!result.ok) {
      setFileFieldError(result.error);
      return;
    }
    setFileFieldError(null);
  };

  const handleConnect = async () => {
    if (!hasYaml && !configured) {
      toast({
        title: "API client file required",
        description: "Upload or paste api_client.yaml to connect.",
        variant: "destructive",
      });
      return;
    }
    if (pasteOverLimit || fileFieldError === API_CLIENT_YAML_TOO_LARGE) {
      setFileFieldError(API_CLIENT_YAML_TOO_LARGE);
      return;
    }
    if (hasYaml) {
      const result = validateApiClientYamlText(yamlText);
      if (!result.ok) {
        setFileFieldError(result.error);
        return;
      }
    }
    if (configured && !isStaff) {
      toast({
        title: "Staff only",
        description: "Only Find Evil staff can replace this connection.",
        variant: "destructive",
      });
      return;
    }
    if (configured && !hasYaml) {
      // Blank YAML keep is allowed on replace — confirm intent.
      if (
        !window.confirm(
          "No new file was provided. Keep the saved API client file and re-test with the current settings?"
        )
      ) {
        return;
      }
    }

    setConnecting(true);
    setConnectError(null);
    try {
      const body = buildBody();

      // Live test first so plain-language errors surface before save/replace.
      const testRes = await apiFetch(`${basePath}/test/`, {
        method: "POST",
        body,
      });
      const testText = await testRes.text();
      const testParsed = parseApiResponseBody<VelociraptorTestResult>(testText);
      if (!testRes.ok || !testParsed.parseOk || !testParsed.data.ok) {
        const message = messageFromFailedApiResponse(
          testRes.status,
          testText,
          testParsed,
          "Connection test failed"
        );
        setConnectError(message);
        throw new Error(message);
      }

      const dialed = formatServerTarget(
        testParsed.data.dialed_host || testParsed.data.prefill_host || undefined,
        testParsed.data.dialed_port ?? testParsed.data.prefill_port ?? undefined
      );
      setLastDialed(dialed);

      // Re-build body (FormData is single-use after fetch).
      const persistBody = buildBody();
      const persistRes = await apiFetch(
        configured ? `${basePath}/replace/` : `${basePath}/save/`,
        {
          method: configured ? "PUT" : "POST",
          body: persistBody,
        }
      );
      const persistText = await persistRes.text();
      const persistParsed = parseApiResponseBody<{
        configured?: boolean;
        error?: string;
        verification?: { detail?: string };
      }>(persistText);
      if (!persistRes.ok || !persistParsed.parseOk) {
        throw new Error(
          messageFromFailedApiResponse(
            persistRes.status,
            persistText,
            persistParsed,
            configured ? "Replace failed" : "Connect failed"
          )
        );
      }

      toast({
        title: configured ? "Connection replaced" : "Connected",
        description: `Find Evil Core reached ${dialed}. The API client file is stored encrypted and is never shown again.`,
      });
      setYamlText("");
      setFileName(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
      await onSaved();
      await onIntegrationChange?.();
    } catch (e) {
      const message = e instanceof Error ? e.message : "Could not connect.";
      setConnectError(message);
      toast({
        title: configured ? "Replace failed" : "Connect failed",
        description: message,
        variant: "destructive",
      });
    } finally {
      setConnecting(false);
    }
  };

  const title = configured ? "Replace Velociraptor connection" : "Connect Velociraptor";
  const primaryLabel = configured ? "Replace connection" : "Connect";

  return (
    <>
      <DialogHeader className="shrink-0 gap-2 px-6 pb-3 pt-6 pr-12 text-left sm:text-left">
        <DialogTitle className="text-lg">{title}</DialogTitle>
        <DialogDescription className="text-xs text-muted-foreground">
          {configured
            ? "Upload or paste a new api_client.yaml. Staff only."
            : "Upload or paste a single api_client.yaml. Find Evil Core reads the server address and certificates from the file."}
        </DialogDescription>
      </DialogHeader>

      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-6 pb-4">
        <VelociraptorHelpBox />

        <div
          className={cn(
            "space-y-1.5 rounded-md border border-dashed p-3 transition-colors",
            isDragOver &&
              "border-primary bg-primary/5 ring-2 ring-primary/30",
            zoneDisabled && "opacity-60"
          )}
          data-testid="vr-api-client-dropzone"
          data-drag-over={isDragOver ? "true" : "false"}
          onDragEnter={onZoneDragEnter}
          onDragOver={onZoneDragOver}
          onDragLeave={onZoneDragLeave}
          onDrop={onZoneDrop}
          onDragEnd={clearDragOver}
        >
          <Label htmlFor="vr-api-client-file">API client file</Label>
          <p
            id="vr-api-client-file-hint"
            className="text-xs text-muted-foreground"
          >
            Drag and drop api_client.yaml here, or press Enter to choose a file
          </p>
          {isDragOver ? (
            <p
              className="text-sm font-medium text-primary"
              data-testid="vr-api-client-drag-hint"
            >
              Drop api_client.yaml here
            </p>
          ) : null}
          <Input
            id="vr-api-client-file"
            ref={fileInputRef}
            type="file"
            accept=".yaml,.yml,text/yaml,text/plain"
            aria-describedby="vr-api-client-file-hint"
            aria-invalid={fileFieldError ? true : undefined}
            onChange={(e) => {
              void handleFileChange(e.target.files?.[0] ?? null);
            }}
            disabled={zoneDisabled}
            className="focus-visible:ring-2 focus-visible:ring-ring"
          />
          {fileName ? (
            <p
              className="text-xs text-muted-foreground"
              role="status"
              data-testid="vr-api-client-loaded"
            >
              Loaded <span className="font-mono">{fileName}</span> in the browser
              (contents are never echoed back).
            </p>
          ) : null}
          {fileStatusMessage && !fileName ? (
            <p className="sr-only" role="status">
              {fileStatusMessage}
            </p>
          ) : null}
          {fileFieldError ? (
            <p
              className="text-xs text-destructive"
              role="alert"
              data-testid="vr-api-client-file-error"
            >
              {fileFieldError}
            </p>
          ) : null}
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="vr-api-client-paste">Or paste YAML</Label>
          <Textarea
            id="vr-api-client-paste"
            className="min-h-[7rem] font-mono text-xs"
            placeholder="# paste api_client.yaml here"
            value={yamlText}
            onChange={(e) => {
              handlePasteChange(e.target.value);
            }}
            disabled={zoneDisabled}
            spellCheck={false}
            autoComplete="off"
            aria-invalid={
              fileFieldError && !fileName ? true : undefined
            }
          />
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="vr-org-id">
            Velociraptor org id{" "}
            <span className="font-normal text-muted-foreground">(optional)</span>
          </Label>
          <Input
            id="vr-org-id"
            className="font-mono"
            placeholder="Leave blank for the default org"
            value={orgId}
            onChange={(e) => setOrgId(e.target.value)}
            disabled={connecting || loading}
          />
        </div>

        {configured && isStaff ? (
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="vr-server-override">
                Server address{" "}
                <span className="font-normal text-muted-foreground">(optional)</span>
              </Label>
              <Input
                id="vr-server-override"
                className="font-mono"
                placeholder="From file if blank"
                value={overrideHost}
                onChange={(e) => setOverrideHost(e.target.value)}
                disabled={connecting || loading}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="vr-port-override">
                API port{" "}
                <span className="font-normal text-muted-foreground">(optional)</span>
              </Label>
              <Input
                id="vr-port-override"
                type="number"
                min={1}
                max={65535}
                className="font-mono"
                placeholder="8001"
                value={overridePort}
                onChange={(e) => setOverridePort(e.target.value)}
                disabled={connecting || loading}
              />
            </div>
          </div>
        ) : null}

        {lastDialed ? (
          <Alert className="py-2">
            <Info />
            <AlertTitle className="text-sm">Server from API client file</AlertTitle>
            <AlertDescription className="font-mono text-xs">
              {lastDialed}
            </AlertDescription>
          </Alert>
        ) : null}

        {connectError ? (
          <Alert variant="destructive" className="py-2" data-testid="vr-connect-error">
            <AlertTriangle />
            <AlertTitle className="text-sm">Could not connect</AlertTitle>
            <AlertDescription className="text-xs">{connectError}</AlertDescription>
          </Alert>
        ) : null}

        {!configured && status?.limits ? (
          <>
            <Separator />
            <div className="text-xs text-muted-foreground" data-testid="velociraptor-size-limits-preview">
              Default size limits after connect:{" "}
              {status.limits.max_file_gib ?? DEFAULT_MAX_FILE_GIB} GiB per file /{" "}
              {status.limits.max_collection_gib ?? DEFAULT_MAX_COLLECTION_GIB} GiB
              per collection (editable by staff later).
            </div>
          </>
        ) : null}
      </div>

      <DialogFooter className="shrink-0 flex-wrap gap-2 border-t px-6 py-4 sm:justify-between">
        {onBack ? (
          <Button type="button" size="sm" variant="ghost" onClick={onBack}>
            Back
          </Button>
        ) : (
          <span />
        )}
        <Button
          type="button"
          size="sm"
          onClick={() => void handleConnect()}
          disabled={
            connecting ||
            loading ||
            pasteOverLimit ||
            yamlTextBlocksConnect ||
            (!hasYaml && !configured) ||
            (configured && !isStaff)
          }
          data-testid="vr-connect-button"
        >
          {connecting ? (
            <Loader2 className="animate-spin" data-icon="inline-start" />
          ) : null}
          {primaryLabel}
        </Button>
      </DialogFooter>
    </>
  );
}
