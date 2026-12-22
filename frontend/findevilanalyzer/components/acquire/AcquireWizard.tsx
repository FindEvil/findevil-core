"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Loader2, RefreshCw, Upload, Cloud, CloudDownload, HardDrive } from "lucide-react";
import { useDropzone } from "react-dropzone";
import { cn } from "@/lib/utils";
import { apiFetch } from "@/lib/api-client";
import { uploadSystemCollectionFile } from "@/lib/system-file-upload";
import { intakePullsEndpoint, type IntakeBrowseObject } from "@/lib/intake-catalog";
import { toast } from "react-hot-toast";
import { formatEdrLastSeen } from "@/lib/edr-system";
import { AcquireStepIndicator } from "./AcquireStepIndicator";
import { ArtifactCatalogPicker } from "./ArtifactCatalogPicker";
import { CollectionProfileManager } from "./CollectionProfileManager";
import { SaveCollectionProfileDialog } from "./SaveCollectionProfileDialog";
import { selectionSummaryCount } from "./artifact-catalog";
import { CloudBucketBrowseStep } from "./CloudBucketBrowseStep";
import { OfflineConfirmStep } from "./OfflineConfirmStep";
import { OfflineAddEvidenceConfirmStep } from "./OfflineAddEvidenceConfirmStep";
import {
  resolveOfflineConfirmOutcome,
  summarizeOfflineConfirmResults,
} from "./offline-confirm";
import { decideWizardDismiss } from "./offline-wizard-dismiss";
import { runOfflineStorePipeline } from "./offline-pipeline";
import {
  applyIngestSnapshot,
  extractIngestErrorMessage,
  retryKind,
  type SystemIngestSnapshot,
} from "./offline-progress";
import {
  ACQUIRE_STEPS_ADD_OFFLINE_TO_HOST,
  ACQUIRE_STEPS_CLOUD_BUCKET,
  ACQUIRE_STEPS_EDR,
  ACQUIRE_STEPS_OFFLINE,
  offlineOverallProgress,
  offlineProgressLabel,
  packageFilename,
  type AcquisitionHost,
  type AcquisitionJobResult,
  type AcquisitionProfile,
  type AcquireSource,
  type AcquireStepId,
  type CollectionCapabilitiesResponse,
  type CollectionPlanPreview,
  type CollectionProviderCapability,
  type OfflinePackage,
  type OfflineSystemDetails,
  COLLECTION_STARTABLE_STATES,
  CUSTOM_ARTIFACTS_PROFILE_ID,
  onlineStateLabel,
  osProfileFilter,
  profileDisabledReason,
  providerDisplayName,
  type CustomCollectionPath,
} from "./types";

const ARCHIVE_NAME_RE =
  /\.(zip|7z|tar|rar|e01|ex01|s01|l01|lx01|dd|raw|img|001|vhd|vhdx|vmdk)$/i;
const EXTRACTION_POLL_MS = 500;
const EXTRACTION_TIMEOUT_MS = 10 * 60 * 1000;
const NON_ASSIGNABLE_IPS = new Set(["0.0.0.0", "127.0.0.1", "255.255.255.255"]);
const OFFLINE_IN_FLIGHT_PHASES = new Set([
  "uploading",
  "stored",
  "queued",
  "preparing_archive",
  "unzipping",
  "extracting_image",
  "reading_host_details",
]);

function pickPrimaryIp(
  legacyIp: string,
  ipAddresses: string[] | undefined,
  fallback: string
): string {
  if (legacyIp && !NON_ASSIGNABLE_IPS.has(legacyIp)) {
    return legacyIp;
  }
  for (const ip of ipAddresses || []) {
    if (ip && !NON_ASSIGNABLE_IPS.has(ip)) {
      return ip;
    }
  }
  return fallback && !NON_ASSIGNABLE_IPS.has(fallback) ? fallback : "";
}

function buildOfflineConfirmPayload(
  pkg: OfflinePackage,
  options?: { preserveHost?: OfflineSystemDetails }
) {
  const details = options?.preserveHost ?? pkg.details;
  const ipAddress = pickPrimaryIp(
    details.ip_address,
    details.ip_addresses,
    ""
  );
  const suggestedHostname = sanitizeDisplayText(
    details.hostname || details.name
  );
  const payload: Record<string, string> = {
    name: suggestedHostname,
    hostname: suggestedHostname,
    os: sanitizeDisplayText(details.os),
    os_display_name: sanitizeDisplayText(details.os_display_name),
    upload_filename: packageFilename(pkg),
  };
  if (pkg.cloudSource) {
    payload.source = "cloud_intake";
  }
  if (ipAddress) {
    payload.ip_address = ipAddress;
  }
  return payload;
}

function parseConfirmApiError(data: unknown, fallback: string): string {
  if (!data || typeof data !== "object") return fallback;
  const record = data as Record<string, unknown>;
  if (typeof record.error === "string" && record.error) {
    return record.error;
  }
  const messages: string[] = [];
  for (const [field, value] of Object.entries(record)) {
    if (field === "details" || field === "error") continue;
    if (Array.isArray(value)) {
      messages.push(`${field}: ${value.map(String).join(", ")}`);
    } else if (typeof value === "string") {
      messages.push(value);
    }
  }
  return messages[0] || fallback;
}

function stripArchiveExtension(filename: string): string {
  return filename.replace(ARCHIVE_NAME_RE, "");
}

function defaultDetailsFromName(filename: string): OfflineSystemDetails {
  const base = stripArchiveExtension(filename);
  return {
    name: base,
    hostname: base,
    os: "Windows",
    ip_address: "",
    os_display_name: "",
    ip_addresses: [],
  };
}

function defaultDetailsFromFile(file: File): OfflineSystemDetails {
  return defaultDetailsFromName(file.name);
}

function newOfflinePackage(file: File): OfflinePackage {
  return {
    id: `${file.name}-${file.size}-${file.lastModified}`,
    file,
    filename: file.name,
    sizeBytes: file.size,
    uploadProgress: 0,
    extractionProgress: 0,
    bytesDone: 0,
    bytesTotal: 0,
    phase: "pending",
    details: defaultDetailsFromFile(file),
  };
}

function newCloudPackage(bucketId: number, obj: IntakeBrowseObject): OfflinePackage {
  return {
    id: `cloud:${bucketId}:${obj.key}`,
    file: null,
    filename: obj.name,
    sizeBytes: obj.size_bytes,
    cloudSource: {
      bucketId,
      objectKey: obj.key,
      kind: obj.kind === "disk_image" ? "disk_image" : "archive",
    },
    uploadProgress: 100,
    extractionProgress: 0,
    bytesDone: 0,
    bytesTotal: obj.size_bytes,
    phase: "pending",
    details: defaultDetailsFromName(obj.name),
  };
}

function compressedFileIdFromUpload(body: Record<string, unknown>): number | undefined {
  if (typeof body.compressed_file_id === "number") return body.compressed_file_id;
  if (typeof body.id === "number") return body.id;
  const nested = body.compressed_file;
  if (nested && typeof nested === "object" && typeof (nested as { id?: unknown }).id === "number") {
    return (nested as { id: number }).id;
  }
  return undefined;
}

async function pollUntilSystemReady(
  systemId: number,
  onSnapshot?: (data: Record<string, unknown>) => void
): Promise<Record<string, unknown>> {
  const started = Date.now();
  while (Date.now() - started < EXTRACTION_TIMEOUT_MS) {
    const res = await apiFetch(`/api/systems/${systemId}/`);
    if (!res.ok) {
      throw new Error("Failed to check extraction status");
    }
    const data = (await res.json()) as Record<string, unknown>;
    onSnapshot?.(data);
    if (data.status === "Extraction Failed") {
      throw new Error(
        extractIngestErrorMessage(data as SystemIngestSnapshot) || "Extraction failed"
      );
    }
    if (data.status === "Awaiting Confirmation") {
      return data;
    }
    await new Promise((resolve) => setTimeout(resolve, EXTRACTION_POLL_MS));
  }
  throw new Error("Extraction timed out");
}

function sanitizeDisplayText(value: unknown): string {
  return String(value ?? "").replace(/\0/g, "").trim();
}

function systemToDetails(data: Record<string, unknown>, fallback: OfflineSystemDetails): OfflineSystemDetails {
  const ipAddresses = Array.isArray(data.ip_addresses)
    ? data.ip_addresses.map((ip) => String(ip))
    : fallback.ip_addresses;
  const legacyIp = String(data.ip_address || "");

  return {
    name: sanitizeDisplayText(data.name || fallback.name),
    hostname: sanitizeDisplayText(data.hostname || data.name || fallback.hostname),
    os: sanitizeDisplayText(data.os || fallback.os),
    ip_address: pickPrimaryIp(legacyIp, ipAddresses, fallback.ip_address || ""),
    os_display_name: sanitizeDisplayText(
      data.os_display_name || data.os_version || fallback.os_display_name || ""
    ),
    ip_addresses: ipAddresses,
  };
}

interface AcquireWizardProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  organizationId: number;
  /** When opening from a system sidebar, skip host picker for EDR collection. */
  preselectedSystemId?: number;
  preselectedSystemOs?: string;
  /** Upload offline evidence to the preselected system (skip source/host/detail editing). */
  addOfflineEvidenceToSystem?: boolean;
  onComplete?: () => void;
}

export function AcquireWizard({
  open,
  onOpenChange,
  organizationId,
  preselectedSystemId,
  preselectedSystemOs,
  addOfflineEvidenceToSystem = false,
  onComplete,
}: AcquireWizardProps) {
  const router = useRouter();
  const [step, setStep] = useState<AcquireStepId>("source");
  const [source, setSource] = useState<AcquireSource>("edr");
  const [hosts, setHosts] = useState<AcquisitionHost[]>([]);
  const [hostsLoading, setHostsLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [profiles, setProfiles] = useState<AcquisitionProfile[]>([]);
  const [profilesLoading, setProfilesLoading] = useState(false);
  const [selectedHostId, setSelectedHostId] = useState<number | null>(preselectedSystemId ?? null);
  const [selectedProfileId, setSelectedProfileId] = useState<string | null>(null);
  const [collectionCapabilities, setCollectionCapabilities] = useState<
    CollectionProviderCapability[]
  >([]);
  const [capabilitiesLoading, setCapabilitiesLoading] = useState(false);
  const [selectedProvider, setSelectedProvider] = useState<string | null>(null);
  const [collectionPlanPreview, setCollectionPlanPreview] = useState<CollectionPlanPreview | null>(
    null
  );
  const [planPreviewLoading, setPlanPreviewLoading] = useState(false);
  const [selectedArtifactIds, setSelectedArtifactIds] = useState<string[]>([]);
  const [customCollectionPaths, setCustomCollectionPaths] = useState<CustomCollectionPath[]>([]);
  const [profileManagerOpen, setProfileManagerOpen] = useState(false);
  const [saveProfileOpen, setSaveProfileOpen] = useState(false);
  const [hostSearch, setHostSearch] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const [offlinePackages, setOfflinePackages] = useState<OfflinePackage[]>([]);
  const [offlineUploading, setOfflineUploading] = useState(false);
  const [offlineConfirming, setOfflineConfirming] = useState(false);
  const [abandonOpen, setAbandonOpen] = useState(false);
  const abandonOpenRef = useRef(false);
  const ignoreOverlayDismissRef = useRef(false);
  const ignoreOverlayDismissTimerRef = useRef<number | null>(null);
  const discardingRef = useRef(false);
  const [existingHostSnapshot, setExistingHostSnapshot] = useState<OfflineSystemDetails | null>(
    null
  );
  const [nowMs, setNowMs] = useState(() => Date.now());

  const steps = addOfflineEvidenceToSystem
    ? ACQUIRE_STEPS_ADD_OFFLINE_TO_HOST
    : source === "offline"
      ? ACQUIRE_STEPS_OFFLINE
      : source === "cloud_bucket"
        ? ACQUIRE_STEPS_CLOUD_BUCKET
        : ACQUIRE_STEPS_EDR;

  const selectedHost = useMemo(
    () => hosts.find((host) => host.id === selectedHostId) ?? null,
    [hosts, selectedHostId]
  );

  const selectedProfile = useMemo(
    () =>
      selectedProfileId && selectedProfileId !== CUSTOM_ARTIFACTS_PROFILE_ID
        ? profiles.find((profile) => profile.id === selectedProfileId) ?? null
        : null,
    [profiles, selectedProfileId]
  );

  const builtinProfiles = useMemo(
    () => profiles.filter((p) => p.source !== "custom"),
    [profiles]
  );

  const orgCustomProfiles = useMemo(
    () => profiles.filter((p) => p.source === "custom"),
    [profiles]
  );

  const isCustomArtifactsSelection =
    selectedProfileId === CUSTOM_ARTIFACTS_PROFILE_ID;

  const reset = useCallback(() => {
    setStep("source");
    setSource("edr");
    setHosts([]);
    setProfiles([]);
    setSelectedHostId(preselectedSystemId ?? null);
    setSelectedProfileId(null);
    setSelectedArtifactIds([]);
    setCustomCollectionPaths([]);
    setProfileManagerOpen(false);
    setSaveProfileOpen(false);
    setCollectionCapabilities([]);
    setCapabilitiesLoading(false);
    setSelectedProvider(null);
    setHostSearch("");
    setError("");
    setSubmitting(false);
    setOfflinePackages([]);
    setOfflineUploading(false);
    setOfflineConfirming(false);
    setAbandonOpen(false);
    abandonOpenRef.current = false;
    ignoreOverlayDismissRef.current = false;
    discardingRef.current = false;
    if (ignoreOverlayDismissTimerRef.current != null) {
      window.clearTimeout(ignoreOverlayDismissTimerRef.current);
      ignoreOverlayDismissTimerRef.current = null;
    }
    setExistingHostSnapshot(null);
  }, [preselectedSystemId]);

  const loadExistingHostSnapshot = useCallback(async (systemId: number) => {
    const res = await apiFetch(`/api/systems/${systemId}/`);
    if (!res.ok) {
      throw new Error("Failed to load host details");
    }
    const data = (await res.json()) as Record<string, unknown>;
    const snapshot = systemToDetails(data, defaultDetailsFromFile(new File([], "host")));
    setExistingHostSnapshot(snapshot);
    return snapshot;
  }, []);

  useEffect(() => {
    if (!open) {
      reset();
      return;
    }
    if (addOfflineEvidenceToSystem && preselectedSystemId) {
      setSelectedHostId(preselectedSystemId);
      setSource("offline");
      setStep("offline");
      void loadExistingHostSnapshot(preselectedSystemId).catch((err) => {
        setError(err instanceof Error ? err.message : "Failed to load host details");
      });
      return;
    }
    if (preselectedSystemId) {
      setSelectedHostId(preselectedSystemId);
      setSource("edr");
      setStep("profile");
    }
  }, [open, preselectedSystemId, addOfflineEvidenceToSystem, reset, loadExistingHostSnapshot]);

  const fetchHosts = useCallback(async () => {
    setHostsLoading(true);
    setError("");
    try {
      const res = await apiFetch(`/api/organizations/${organizationId}/acquisition-hosts/`);
      if (!res.ok) throw new Error("Failed to load EDR hosts");
      const data = await res.json();
      setHosts(Array.isArray(data.hosts) ? data.hosts : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load hosts");
    } finally {
      setHostsLoading(false);
    }
  }, [organizationId]);

  const fetchProfiles = useCallback(async (os: string) => {
    setProfilesLoading(true);
    setError("");
    try {
      const filter = osProfileFilter(os);
      const res = await apiFetch(`/api/acquisition-profiles/?os=${encodeURIComponent(filter)}`);
      if (!res.ok) throw new Error("Failed to load acquisition profiles");
      const data = await res.json();
      setProfiles(Array.isArray(data.profiles) ? data.profiles : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load profiles");
    } finally {
      setProfilesLoading(false);
    }
  }, []);

  const handleSyncHosts = async () => {
    setSyncing(true);
    setError("");
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/integrations/crowdstrike/sync/`,
        { method: "POST" }
      );
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || "Host sync failed");
      }
      await fetchHosts();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Host sync failed");
    } finally {
      setSyncing(false);
    }
  };

  useEffect(() => {
    if (!open || step !== "host" || source !== "edr") return;
    void fetchHosts();
  }, [open, step, source, fetchHosts]);

  useEffect(() => {
    if (!open || step !== "profile" || source !== "edr") return;
    const os = selectedHost?.os || preselectedSystemOs || "Windows";
    void fetchProfiles(os);
  }, [open, step, source, selectedHost, preselectedSystemOs, fetchProfiles]);

  const fetchCollectionCapabilities = useCallback(async (hostId: number) => {
    setCapabilitiesLoading(true);
    try {
      const res = await apiFetch(`/api/systems/${hostId}/collection-capabilities/`);
      if (!res.ok) throw new Error("Failed to load collection capabilities");
      const data = (await res.json()) as CollectionCapabilitiesResponse;
      const providers = Array.isArray(data.providers) ? data.providers : [];
      setCollectionCapabilities(providers);
      const startable = providers.filter((row) =>
        COLLECTION_STARTABLE_STATES.includes(row.state)
      );
      setSelectedProvider(startable.length === 1 ? startable[0].provider : null);
    } catch (err) {
      setCollectionCapabilities([]);
      setSelectedProvider(null);
      setError(err instanceof Error ? err.message : "Failed to load collection capabilities");
    } finally {
      setCapabilitiesLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!open || source !== "edr" || !selectedHostId) return;
    if (step !== "profile" && step !== "review") return;
    void fetchCollectionCapabilities(selectedHostId);
  }, [open, source, selectedHostId, step, fetchCollectionCapabilities]);

  const startableProviders = useMemo(
    () =>
      collectionCapabilities.filter((row) => COLLECTION_STARTABLE_STATES.includes(row.state)),
    [collectionCapabilities]
  );

  const effectiveProvider = useMemo(() => {
    if (selectedProvider) return selectedProvider;
    if (startableProviders.length === 1) return startableProviders[0].provider;
    return null;
  }, [selectedProvider, startableProviders]);

  useEffect(() => {
    if (!open || step !== "review" || !selectedHostId || !effectiveProvider) {
      setCollectionPlanPreview(null);
      return;
    }
    if (!selectedProfileId) {
      setCollectionPlanPreview(null);
      return;
    }
    if (
      isCustomArtifactsSelection &&
      !selectedArtifactIds.length &&
      !customCollectionPaths.length
    ) {
      setCollectionPlanPreview(null);
      return;
    }
    let cancelled = false;
    setPlanPreviewLoading(true);
    void (async () => {
      try {
        let res: Response;
        if (isCustomArtifactsSelection) {
          res = await apiFetch(`/api/systems/${selectedHostId}/collection-plan/`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              provider: effectiveProvider,
              artifact_ids: selectedArtifactIds,
              custom_paths: customCollectionPaths,
            }),
          });
        } else {
          const params = new URLSearchParams({
            profile_id: selectedProfileId,
            provider: effectiveProvider,
          });
          res = await apiFetch(
            `/api/systems/${selectedHostId}/collection-plan/?${params.toString()}`
          );
        }
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as CollectionPlanPreview;
        if (!cancelled) setCollectionPlanPreview(data);
      } catch {
        if (!cancelled) setCollectionPlanPreview(null);
      } finally {
        if (!cancelled) setPlanPreviewLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [
    open,
    step,
    selectedHostId,
    selectedProfileId,
    effectiveProvider,
    isCustomArtifactsSelection,
    selectedArtifactIds,
    customCollectionPaths,
  ]);

  const filteredHosts = useMemo(() => {
    const query = hostSearch.trim().toLowerCase();
    if (!query) return hosts;
    return hosts.filter(
      (host) =>
        host.name.toLowerCase().includes(query) ||
        host.hostname.toLowerCase().includes(query) ||
        (host.ip_address || "").includes(query)
    );
  }, [hosts, hostSearch]);

  const startEdrJob = async () => {
    if (!selectedHostId || !selectedProfileId) return;
    setSubmitting(true);
    setError("");
    try {
      const payload: Record<string, unknown> = {};
      if (isCustomArtifactsSelection) {
        payload.artifact_ids = selectedArtifactIds;
        if (customCollectionPaths.length) {
          payload.custom_paths = customCollectionPaths;
        }
      } else {
        payload.profile_id = selectedProfileId;
      }
      if (startableProviders.length > 1 && selectedProvider) {
        payload.provider = selectedProvider;
      }
      const res = await apiFetch(`/api/systems/${selectedHostId}/acquisition-jobs/`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as AcquisitionJobResult & { error?: string; message?: string };
      if (!res.ok) throw new Error(data.error || "Failed to start acquisition");

      toast.success(
        data.message ||
          "Acquisition started in the background. Track progress on the Systems tab.",
        { duration: 6000 }
      );
      onComplete?.();
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start acquisition");
    } finally {
      setSubmitting(false);
    }
  };

  const offlineBusy = offlineUploading || offlineConfirming;
  const hasActiveOfflineWork = offlinePackages.some((pkg) =>
    OFFLINE_IN_FLIGHT_PHASES.has(pkg.phase)
  );
  const needsElapsedTick = offlinePackages.some(
    (pkg) => pkg.phase === "queued" || pkg.phase === "reading_host_details"
  );

  useEffect(() => {
    if (!needsElapsedTick) return;
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [needsElapsedTick]);

  const unconfirmedSystemIds = useMemo(
    () =>
      Array.from(
        new Set(
          offlinePackages
            .filter(
              (pkg) =>
                pkg.systemId &&
                pkg.phase !== "confirmed" &&
                !pkg.usesExistingSystem
            )
            .map((pkg) => pkg.systemId as number)
        )
      ),
    [offlinePackages]
  );

  const cleanupStagingSystems = useCallback(async () => {
    await Promise.all(
      unconfirmedSystemIds.map(async (systemId) => {
        try {
          await apiFetch(`/api/systems/${systemId}/`, { method: "DELETE" });
        } catch {
          // Best-effort cleanup for abandoned wizard staging systems.
        }
      })
    );
  }, [unconfirmedSystemIds]);

  const updateOfflinePackage = useCallback(
    (packageId: string, patch: Partial<OfflinePackage>) => {
      setOfflinePackages((prev) =>
        prev.map((pkg) => (pkg.id === packageId ? { ...pkg, ...patch } : pkg))
      );
    },
    []
  );

  const handleOfflineDetailsChange = (
    packageId: string,
    field: keyof OfflineSystemDetails,
    value: string
  ) => {
    setOfflinePackages((prev) =>
      prev.map((pkg) =>
        pkg.id === packageId
          ? { ...pkg, details: { ...pkg.details, [field]: value } }
          : pkg
      )
    );
  };

  const handleSuggestedHostnameChange = (packageId: string, value: string) => {
    setOfflinePackages((prev) =>
      prev.map((pkg) =>
        pkg.id === packageId
          ? { ...pkg, details: { ...pkg.details, name: value, hostname: value } }
          : pkg
      )
    );
  };

  const processOfflinePackage = async (pkg: OfflinePackage) => {
    if (!pkg.file) {
      throw new Error(`Missing local file for ${packageFilename(pkg)}`);
    }
    const pkgName = packageFilename(pkg);
    const targetSystemId =
      addOfflineEvidenceToSystem && preselectedSystemId ? preselectedSystemId : null;

    updateOfflinePackage(pkg.id, {
      phase: "uploading",
      uploadProgress: 0,
      extractionProgress: 0,
      bytesDone: 0,
      bytesTotal: 0,
      error: undefined,
      usesExistingSystem: Boolean(targetSystemId),
    });

    let systemId = pkg.systemId ?? targetSystemId;
    if (!systemId) {
      const createRes = await apiFetch(`/api/organizations/${organizationId}/systems`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: stripArchiveExtension(pkgName),
          os: "Windows",
          ip_address: "0.0.0.0",
          assigned_analyst: "",
        }),
      });
      if (!createRes.ok) {
        const body = await createRes.json().catch(() => ({}));
        throw new Error(body.error || `Failed to create system for ${pkgName}`);
      }
      const created = (await createRes.json()) as { id: number };
      systemId = created.id;
    }
    pkg.systemId = systemId;
    updateOfflinePackage(pkg.id, { systemId });

    const uploadRes = await uploadSystemCollectionFile(systemId, pkg.file, {
      deferParsing: true,
      onProgress: ({ percent }) => updateOfflinePackage(pkg.id, { uploadProgress: percent }),
    });
    const uploadBody = (await uploadRes.json().catch(() => ({}))) as Record<string, unknown>;
    if (!uploadRes.ok) {
      throw new Error(
        (typeof uploadBody.error === "string" && uploadBody.error) ||
          `Upload failed for ${pkgName}`
      );
    }
    const compressedFileId = compressedFileIdFromUpload(uploadBody);
    pkg.compressedFileId = compressedFileId;
    pkg.phase = "stored";
    updateOfflinePackage(pkg.id, {
      phase: "stored",
      uploadProgress: 100,
      compressedFileId,
      phaseStartedAt: Date.now(),
    });
  };

  const processCloudPackage = async (pkg: OfflinePackage) => {
    if (!pkg.cloudSource) {
      throw new Error(`Missing cloud bucket source for ${packageFilename(pkg)}`);
    }
    const pkgName = packageFilename(pkg);
    const targetSystemId =
      addOfflineEvidenceToSystem && preselectedSystemId ? preselectedSystemId : null;

    updateOfflinePackage(pkg.id, {
      phase: "uploading",
      uploadProgress: 100,
      extractionProgress: 0,
      bytesDone: 0,
      bytesTotal: pkg.sizeBytes ?? 0,
      error: undefined,
      usesExistingSystem: Boolean(targetSystemId),
    });

    let systemId = pkg.systemId ?? targetSystemId;
    if (!systemId) {
      const createRes = await apiFetch(`/api/organizations/${organizationId}/systems`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: stripArchiveExtension(pkgName),
          os: "Windows",
          ip_address: "0.0.0.0",
          assigned_analyst: "",
        }),
      });
      if (!createRes.ok) {
        const body = await createRes.json().catch(() => ({}));
        throw new Error(body.error || `Failed to create system for ${pkgName}`);
      }
      const created = (await createRes.json()) as { id: number };
      systemId = created.id;
    }
    pkg.systemId = systemId;
    updateOfflinePackage(pkg.id, { systemId });

    const pullRes = await apiFetch(intakePullsEndpoint(organizationId), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        system_id: systemId,
        intake_bucket_id: pkg.cloudSource.bucketId,
        object_key: pkg.cloudSource.objectKey,
        defer_parsing: true,
      }),
    });
    const pullBody = (await pullRes.json().catch(() => ({}))) as Record<string, unknown>;
    if (!pullRes.ok) {
      throw new Error(
        (typeof pullBody.error === "string" && pullBody.error) ||
          `Bucket pull failed for ${pkgName}`
      );
    }
    pkg.phase = "stored";
    updateOfflinePackage(pkg.id, {
      phase: "stored",
      uploadProgress: 100,
      phaseStartedAt: Date.now(),
    });
  };

  const watchOfflineIngest = async (pkg: OfflinePackage) => {
    if (!pkg.systemId) {
      throw new Error(`Missing host for ${packageFilename(pkg)}`);
    }
    const targetSystemId =
      addOfflineEvidenceToSystem && preselectedSystemId ? preselectedSystemId : null;
    const systemData = await pollUntilSystemReady(pkg.systemId, (data) => {
      const patch = applyIngestSnapshot(pkg, data);
      if (patch.phase && patch.phase !== pkg.phase) {
        patch.phaseStartedAt = Date.now();
        pkg.phase = patch.phase;
      }
      if (typeof patch.bytesDone === "number") pkg.bytesDone = patch.bytesDone;
      if (typeof patch.bytesTotal === "number") pkg.bytesTotal = patch.bytesTotal;
      updateOfflinePackage(pkg.id, patch);
    });
    updateOfflinePackage(pkg.id, {
      phase: "ready",
      details: targetSystemId
        ? existingHostSnapshot || systemToDetails(systemData, pkg.details)
        : systemToDetails(systemData, pkg.details),
    });
    pkg.phase = "ready";
  };

  const finishOfflineBatch = (packages: OfflinePackage[]) => {
    const readyCount = packages.filter((pkg) => pkg.phase === "ready").length;
    const failed = packages.filter((pkg) => pkg.phase === "error");
    if (failed.length) {
      if (failed.length === 1) {
        const reason = failed[0].error || "Extraction failed.";
        const punctuated = /[.!?]$/.test(reason) ? reason : `${reason}.`;
        setError(
          readyCount > 0
            ? `${packageFilename(failed[0])}: ${punctuated} Retry it from Upload or continue with the rest.`
            : `${packageFilename(failed[0])}: ${punctuated}`
        );
      } else {
        setError(
          readyCount > 0
            ? `${failed.length} collection packages failed. Go back to Upload to retry, or continue with the rest.`
            : `${failed.length} collection packages failed. Review the errors below and retry.`
        );
      }
    }
    if (readyCount > 0) {
      setStep("offline_confirm");
    }
  };

  const handleOfflineUpload = async () => {
    const pending = offlinePackages.filter((pkg) => pkg.phase === "pending");
    if (!pending.length) return;

    setOfflineUploading(true);
    setError("");

    try {
      const work = pending.map((pkg) => ({ ...pkg }));
      await runOfflineStorePipeline(work, {
        storeOne: processOfflinePackage,
        watchIngest: async (pkg) => {
          try {
            await watchOfflineIngest(pkg);
          } catch (err) {
            const message = err instanceof Error ? err.message : "Unzip failed";
            pkg.phase = "error";
            pkg.error = message;
            updateOfflinePackage(pkg.id, { phase: "error", error: message });
          }
        },
        onStoreError: (pkg, err) => {
          pkg.phase = "error";
          pkg.error = err.message;
          updateOfflinePackage(pkg.id, { phase: "error", error: err.message });
        },
      });
      finishOfflineBatch(work);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Offline upload failed");
    } finally {
      setOfflineUploading(false);
    }
  };

  const handleToggleCloudObject = (bucketId: number, obj: IntakeBrowseObject) => {
    const id = `cloud:${bucketId}:${obj.key}`;
    setOfflinePackages((prev) => {
      const existing = prev.find((pkg) => pkg.id === id);
      if (existing) {
        if (existing.phase !== "pending" && existing.phase !== "error") {
          return prev;
        }
        return prev.filter((pkg) => pkg.id !== id);
      }
      const added = newCloudPackage(bucketId, obj);
      if (addOfflineEvidenceToSystem) {
        return [added];
      }
      return [...prev, added];
    });
  };

  const handleRemoveCloudPackage = (packageId: string) => {
    setOfflinePackages((prev) => prev.filter((pkg) => pkg.id !== packageId));
  };

  const handleCloudPull = async () => {
    const pending = offlinePackages.filter((pkg) => pkg.phase === "pending" && pkg.cloudSource);
    if (!pending.length) return;

    setOfflineUploading(true);
    setError("");

    try {
      const work = pending.map((pkg) => ({ ...pkg }));
      await runOfflineStorePipeline(work, {
        storeOne: processCloudPackage,
        watchIngest: async (pkg) => {
          try {
            await watchOfflineIngest(pkg);
          } catch (err) {
            const message = err instanceof Error ? err.message : "Bucket pull failed";
            pkg.phase = "error";
            pkg.error = message;
            updateOfflinePackage(pkg.id, { phase: "error", error: message });
          }
        },
        onStoreError: (pkg, err) => {
          pkg.phase = "error";
          pkg.error = err.message;
          updateOfflinePackage(pkg.id, { phase: "error", error: err.message });
        },
      });
      finishOfflineBatch(work);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Cloud bucket pull failed");
    } finally {
      setOfflineUploading(false);
    }
  };

  const handleOfflineRetry = async (pkg: OfflinePackage) => {
    if (pkg.cloudSource) {
      setOfflineUploading(true);
      setError("");
      const work = { ...pkg, error: undefined };
      try {
        await processCloudPackage(work);
        await watchOfflineIngest(work);
        finishOfflineBatch([{ ...work, phase: "ready" }]);
      } catch (err) {
        const message = err instanceof Error ? err.message : "Retry failed";
        updateOfflinePackage(pkg.id, { phase: "error", error: message });
        setError(message);
      } finally {
        setOfflineUploading(false);
      }
      return;
    }

    const kind = retryKind(pkg);
    const pkgName = packageFilename(pkg);
    if (!kind) return;
    setOfflineUploading(true);
    setError("");
    const work = { ...pkg, error: undefined };
    try {
      if (kind === "store") {
        await processOfflinePackage(work);
      } else if (!work.systemId || !work.compressedFileId) {
        throw new Error(`Missing stored object for ${pkgName}`);
      } else {
        const res = await apiFetch(`/api/systems/${work.systemId}/uploads/reingest/`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            compressed_file_id: work.compressedFileId,
            defer_parsing: true,
          }),
        });
        if (!res.ok) {
          const body = await res.json().catch(() => ({}));
          throw new Error(body.error || `Failed to retry unzip for ${pkgName}`);
        }
        updateOfflinePackage(pkg.id, {
          phase: "queued",
          error: undefined,
          phaseStartedAt: Date.now(),
        });
        work.phase = "queued";
      }
      await watchOfflineIngest(work);
      finishOfflineBatch([{ ...work, phase: "ready" }]);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Retry failed";
      updateOfflinePackage(pkg.id, { phase: "error", error: message });
      setError(message);
    } finally {
      setOfflineUploading(false);
    }
  };

  const handleOfflineConfirm = async () => {
    const ready = offlinePackages.filter((pkg) => pkg.phase === "ready");
    if (!ready.length) return;

    setOfflineConfirming(true);
    setError("");

    try {
      const results = await Promise.allSettled(
        ready.map(async (pkg) => {
          const pkgName = packageFilename(pkg);
          if (!pkg.systemId) {
            throw new Error(`Missing host for ${pkgName}`);
          }
          const res = await apiFetch(
            `/api/systems/${pkg.systemId}/confirm-offline-evidence/`,
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(
                buildOfflineConfirmPayload(
                  pkg,
                  pkg.usesExistingSystem && existingHostSnapshot
                    ? { preserveHost: existingHostSnapshot }
                    : undefined
                )
              ),
            }
          );
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            throw new Error(
              parseConfirmApiError(data, `Failed to confirm ${pkgName}`)
            );
          }
          updateOfflinePackage(pkg.id, { phase: "confirmed" });
          return pkgName;
        })
      );

      const outcome = summarizeOfflineConfirmResults(results);

      if (!outcome.succeededCount) {
        const message = outcome.failureMessages[0] || "Failed to confirm offline evidence";
        throw new Error(message);
      }

      const resolution = resolveOfflineConfirmOutcome(outcome);
      if (resolution.errorMessage) {
        setError(resolution.errorMessage);
      }

      const toastMessage =
        resolution.shouldCloseWizard &&
        addOfflineEvidenceToSystem &&
        outcome.succeededCount === 1
          ? "Evidence added. Parsing will continue in the background."
          : resolution.toastMessage;
      toast.success(toastMessage, { duration: 6000 });
      onComplete?.();
      if (resolution.shouldCloseWizard) {
        onOpenChange(false);
        if (!addOfflineEvidenceToSystem) {
          router.push(`/organization/${organizationId}/systems`);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to confirm offline evidence");
    } finally {
      setOfflineConfirming(false);
    }
  };

  const armIgnoreOverlayDismiss = () => {
    ignoreOverlayDismissRef.current = true;
    if (ignoreOverlayDismissTimerRef.current != null) {
      window.clearTimeout(ignoreOverlayDismissTimerRef.current);
    }
    ignoreOverlayDismissTimerRef.current = window.setTimeout(() => {
      ignoreOverlayDismissRef.current = false;
      ignoreOverlayDismissTimerRef.current = null;
    }, 300);
  };

  const setAbandonPromptOpen = (next: boolean) => {
    abandonOpenRef.current = next;
    setAbandonOpen(next);
  };

  const handleDialogOpenChange = (nextOpen: boolean) => {
    const action = decideWizardDismiss({
      nextOpen,
      abandonAlreadyOpen: abandonOpenRef.current,
      ignoreOverlayDismiss: ignoreOverlayDismissRef.current,
      confirming: offlineConfirming,
      hasActiveOfflineWork,
      hasUnconfirmedSystems: unconfirmedSystemIds.length > 0,
    });
    switch (action) {
      case "open":
        onOpenChange(true);
        return;
      case "ignore":
        return;
      case "block-confirming":
        setError("Confirmation is still in progress. Wait for it to finish before closing.");
        return;
      case "prompt-abandon":
        setAbandonPromptOpen(true);
        return;
      case "close":
        onOpenChange(false);
        return;
    }
  };

  const blockParentDismiss = (event: { preventDefault: () => void }) => {
    if (abandonOpenRef.current || ignoreOverlayDismissRef.current) {
      event.preventDefault();
    }
  };

  const handleAbandonOpenChange = (next: boolean) => {
    if (next) {
      setAbandonPromptOpen(true);
      return;
    }
    setAbandonPromptOpen(false);
    if (discardingRef.current) {
      return;
    }
    armIgnoreOverlayDismiss();
  };

  const confirmAbandonWizard = async () => {
    if (offlineConfirming) {
      setAbandonPromptOpen(false);
      setError("Confirmation is still in progress. Wait for it to finish before discarding.");
      return;
    }
    discardingRef.current = true;
    setAbandonPromptOpen(false);
    ignoreOverlayDismissRef.current = false;
    await cleanupStagingSystems();
    onOpenChange(false);
    discardingRef.current = false;
  };

  const goNext = () => {
    setError("");
    if (step === "source") {
      if (source === "offline") {
        setOfflinePackages((prev) => prev.filter((pkg) => !pkg.cloudSource));
        setStep("offline");
      } else if (source === "cloud_bucket") {
        setOfflinePackages((prev) => prev.filter((pkg) => Boolean(pkg.cloudSource)));
        setStep("cloud_bucket");
      } else if (preselectedSystemId) {
        setStep("profile");
      } else {
        setStep("host");
      }
      return;
    }
    if (step === "host") {
      if (!selectedHostId) {
        setError("Select a host to continue.");
        return;
      }
      setStep("profile");
      return;
    }
    if (step === "profile") {
      if (!selectedProfileId) {
        setError("Select an acquisition profile or custom artifacts.");
        return;
      }
      if (isCustomArtifactsSelection) {
        if (!selectedArtifactIds.length && !customCollectionPaths.length) {
          setError("Select at least one catalog artifact or add a custom path.");
          return;
        }
      }
      const disabledReason = profileDisabledReason(collectionCapabilities, selectedProfileId);
      if (disabledReason) {
        setError(disabledReason);
        return;
      }
      if (startableProviders.length > 1 && !selectedProvider) {
        setError("Choose which EDR will run this collection.");
        return;
      }
      setStep("review");
      return;
    }
    if (step === "review") {
      if (startableProviders.length > 1 && !selectedProvider) {
        setError("Choose which EDR will run this collection.");
        return;
      }
      void startEdrJob();
    }
  };

  const goBack = () => {
    setError("");
    if (addOfflineEvidenceToSystem) {
      if (step === "offline_confirm") setStep("offline");
      return;
    }
    if (step === "host") setStep("source");
    else if (step === "profile") setStep(preselectedSystemId ? "source" : "host");
    else if (step === "review") setStep("profile");
    else if (step === "offline") setStep("source");
    else if (step === "cloud_bucket") setStep("source");
    else if (step === "offline_confirm") {
      setStep(source === "cloud_bucket" ? "cloud_bucket" : "offline");
    }
  };

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop: (accepted) => {
      setOfflinePackages((prev) => {
        const existingIds = new Set(prev.map((pkg) => pkg.id));
        const additions = accepted
          .map(newOfflinePackage)
          .filter((pkg) => !existingIds.has(pkg.id));
        return [...prev, ...additions];
      });
    },
    accept: {
      "application/zip": [".zip"],
      "application/x-7z-compressed": [".7z"],
      "application/x-tar": [".tar"],
      "application/x-rar-compressed": [".rar"],
      "application/octet-stream": [".vbk", ".e01", ".vhd", ".vhdx", ".vmdk", ".dd", ".raw"],
    },
    multiple: !addOfflineEvidenceToSystem,
    maxFiles: addOfflineEvidenceToSystem ? 1 : undefined,
    disabled: offlineUploading,
  });

  const pendingOfflineCount = offlinePackages.filter((pkg) => pkg.phase === "pending").length;
  const readyOfflineCount = offlinePackages.filter((pkg) => pkg.phase === "ready").length;

  return (
    <>
      <Dialog open={open} onOpenChange={handleDialogOpenChange}>
      <DialogContent
        className={cn(
          "max-h-[90vh] overflow-y-auto",
          step === "offline_confirm" || step === "cloud_bucket" || step === "profile"
            ? "max-w-[min(96vw,80rem)]"
            : "max-w-3xl"
        )}
        onPointerDownOutside={blockParentDismiss}
        onInteractOutside={blockParentDismiss}
        onFocusOutside={blockParentDismiss}
        onEscapeKeyDown={(event) => {
          if (abandonOpenRef.current) event.preventDefault();
        }}
      >
        <DialogHeader>
          <DialogTitle>
            {addOfflineEvidenceToSystem ? "Add evidence" : "Acquire evidence"}
          </DialogTitle>
          <DialogDescription>
            {addOfflineEvidenceToSystem
              ? "Upload an offline collection package for this host. Parsing starts after you confirm."
              : "Collect forensic artifacts from EDR-managed hosts, upload an offline collection, or import from a cloud bucket."}
          </DialogDescription>
        </DialogHeader>

        <AcquireStepIndicator steps={steps} currentStep={step} className="mb-6" />

        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {step === "source" && (
          <div className="grid gap-4 sm:grid-cols-3">
            <button
              type="button"
              className={cn(
                "rounded-lg border p-6 text-left transition-colors hover:border-primary",
                source === "edr" && "border-primary bg-primary/5"
              )}
              onClick={() => setSource("edr")}
            >
              <Cloud className="mb-3 h-8 w-8 text-primary" />
              <h3 className="font-semibold">Collect from EDR</h3>
              <p className="mt-1 text-sm text-muted-foreground">
                Pull artifacts from online Falcon-managed hosts using a triage profile.
              </p>
            </button>
            <button
              type="button"
              className={cn(
                "rounded-lg border p-6 text-left transition-colors hover:border-primary",
                source === "offline" && "border-primary bg-primary/5"
              )}
              onClick={() => setSource("offline")}
            >
              <HardDrive className="mb-3 h-8 w-8 text-primary" />
              <h3 className="font-semibold">Upload offline evidence</h3>
              <p className="mt-1 text-sm text-muted-foreground">
                Upload a collection package, Veeam full backup (.vbk), or disk image.
              </p>
            </button>
            <button
              type="button"
              className={cn(
                "rounded-lg border p-6 text-left transition-colors hover:border-primary",
                source === "cloud_bucket" && "border-primary bg-primary/5"
              )}
              onClick={() => setSource("cloud_bucket")}
            >
              <CloudDownload className="mb-3 h-8 w-8 text-primary" />
              <h3 className="font-semibold">Import from cloud bucket</h3>
              <p className="mt-1 text-sm text-muted-foreground">
                Browse a connected S3, GCS, or OCI bucket to pull triage collections or disk images.
              </p>
            </button>
          </div>
        )}

        {step === "host" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                placeholder="Search hosts…"
                value={hostSearch}
                onChange={(e) => setHostSearch(e.target.value)}
                className="max-w-sm"
              />
              <Button variant="outline" size="sm" onClick={() => void fetchHosts()} disabled={hostsLoading}>
                Refresh
              </Button>
              <Button variant="outline" size="sm" onClick={() => void handleSyncHosts()} disabled={syncing}>
                {syncing ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <RefreshCw className="mr-2 h-4 w-4" />}
                Sync from Falcon
              </Button>
            </div>
            {hostsLoading ? (
              <div className="flex items-center gap-2 text-muted-foreground py-8 justify-center">
                <Loader2 className="h-5 w-5 animate-spin" /> Loading hosts…
              </div>
            ) : filteredHosts.length === 0 ? (
              <p className="text-sm text-muted-foreground py-4">
                No EDR-managed hosts found. Connect Falcon and sync hosts from organization settings.
              </p>
            ) : (
              <div className="rounded-md border max-h-72 overflow-y-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Host</TableHead>
                      <TableHead>OS</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Last seen</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredHosts.map((host) => {
                      const online = (host.edr_online_state || "").toLowerCase() === "online";
                      const selected = host.id === selectedHostId;
                      return (
                        <TableRow
                          key={host.id}
                          className={cn("cursor-pointer", selected && "bg-muted/60")}
                          onClick={() => setSelectedHostId(host.id)}
                        >
                          <TableCell>
                            <div className="font-medium">{host.hostname || host.name}</div>
                            <div className="text-xs text-muted-foreground">{host.ip_address || "—"}</div>
                          </TableCell>
                          <TableCell>{host.os_display_name || host.os}</TableCell>
                          <TableCell>
                            <Badge variant={online ? "default" : "secondary"}>
                              {onlineStateLabel(host.edr_online_state)}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-sm text-muted-foreground">
                            {formatEdrLastSeen(host.last_edr_sync)}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            )}
          </div>
        )}

        {step === "profile" && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-sm text-muted-foreground">
                Choose a built-in profile, an organization profile, or pick individual artifacts.
              </p>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setProfileManagerOpen(true)}
              >
                Manage profiles
              </Button>
            </div>
            {profilesLoading ? (
              <div className="flex items-center gap-2 text-muted-foreground py-8 justify-center">
                <Loader2 className="h-5 w-5 animate-spin" /> Loading profiles…
              </div>
            ) : capabilitiesLoading ? (
              <div className="flex items-center gap-2 text-muted-foreground py-4 justify-center">
                <Loader2 className="h-5 w-5 animate-spin" /> Checking EDR support…
              </div>
            ) : (
              <>
                {startableProviders.length > 1 ? (
                  <div className="space-y-2">
                    <Label>EDR for compatibility preview</Label>
                    <div className="flex flex-wrap gap-2">
                      {startableProviders.map((row) => (
                        <Button
                          key={row.provider}
                          type="button"
                          size="sm"
                          variant={selectedProvider === row.provider ? "default" : "outline"}
                          onClick={() => setSelectedProvider(row.provider)}
                        >
                          {providerDisplayName(row.provider)}
                        </Button>
                      ))}
                    </div>
                  </div>
                ) : null}

                {builtinProfiles.length > 0 ? (
                  <section className="space-y-2">
                    <h3 className="text-sm font-semibold">Built-in profiles</h3>
                    <div className="grid gap-3">
                      {builtinProfiles.map((profile) => {
                        const disabledReason = profileDisabledReason(
                          collectionCapabilities,
                          profile.id
                        );
                        const disabled = Boolean(disabledReason);
                        return (
                          <button
                            key={profile.id}
                            type="button"
                            disabled={disabled}
                            className={cn(
                              "rounded-lg border p-4 text-left hover:border-primary",
                              selectedProfileId === profile.id && "border-primary bg-primary/5",
                              disabled && "opacity-60 cursor-not-allowed hover:border-border"
                            )}
                            onClick={() => !disabled && setSelectedProfileId(profile.id)}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <h3 className="font-semibold">{profile.name}</h3>
                              <Badge variant="outline">{profile.artifact_count} artifacts</Badge>
                            </div>
                            <p className="mt-1 text-sm text-muted-foreground">
                              {profile.description}
                            </p>
                            {disabledReason ? (
                              <p className="mt-2 text-xs text-muted-foreground">{disabledReason}</p>
                            ) : (
                              <ul className="mt-3 text-xs text-muted-foreground space-y-1">
                                {profile.artifacts.slice(0, 5).map((artifact) => (
                                  <li key={artifact.label}>• {artifact.label}</li>
                                ))}
                                {profile.artifacts.length > 5 && (
                                  <li>• +{profile.artifacts.length - 5} more</li>
                                )}
                              </ul>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  </section>
                ) : null}

                {orgCustomProfiles.length > 0 ? (
                  <section className="space-y-2">
                    <h3 className="text-sm font-semibold">My organization&apos;s profiles</h3>
                    <div className="grid gap-3">
                      {orgCustomProfiles.map((profile) => {
                        const disabledReason = profileDisabledReason(
                          collectionCapabilities,
                          profile.id
                        );
                        const disabled = Boolean(disabledReason);
                        return (
                          <button
                            key={profile.id}
                            type="button"
                            disabled={disabled}
                            className={cn(
                              "rounded-lg border p-4 text-left hover:border-primary",
                              selectedProfileId === profile.id && "border-primary bg-primary/5",
                              disabled && "opacity-60 cursor-not-allowed hover:border-border"
                            )}
                            onClick={() => !disabled && setSelectedProfileId(profile.id)}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <h3 className="font-semibold">{profile.name}</h3>
                              <Badge variant="outline">{profile.artifact_count} artifacts</Badge>
                            </div>
                            <p className="mt-1 text-sm text-muted-foreground">
                              {profile.description}
                            </p>
                            {disabledReason ? (
                              <p className="mt-2 text-xs text-muted-foreground">{disabledReason}</p>
                            ) : null}
                          </button>
                        );
                      })}
                    </div>
                  </section>
                ) : null}

                <section className="space-y-3">
                  <h3 className="text-sm font-semibold">Custom artifacts</h3>
                  <button
                    type="button"
                    className={cn(
                      "w-full rounded-lg border p-4 text-left hover:border-primary",
                      isCustomArtifactsSelection && "border-primary bg-primary/5"
                    )}
                    onClick={() => setSelectedProfileId(CUSTOM_ARTIFACTS_PROFILE_ID)}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="font-semibold">Choose individual artifacts</h3>
                      <Badge variant="outline">
                        {selectionSummaryCount(selectedArtifactIds, customCollectionPaths)}{" "}
                        selected
                      </Badge>
                    </div>
                    <p className="mt-1 text-sm text-muted-foreground">
                      Browse the DFIR catalog, add custom paths, and preview EDR compatibility.
                    </p>
                  </button>
                  {isCustomArtifactsSelection ? (
                    <ArtifactCatalogPicker
                      osFilter={osProfileFilter(
                        selectedHost?.os || preselectedSystemOs || "Windows"
                      )}
                      selectedArtifactIds={selectedArtifactIds}
                      customPaths={customCollectionPaths}
                      onSelectionChange={(ids, paths) => {
                        setSelectedArtifactIds(ids);
                        setCustomCollectionPaths(paths);
                      }}
                      systemId={selectedHostId}
                      provider={effectiveProvider}
                      startableProviders={startableProviders}
                      selectedProvider={selectedProvider}
                      onProviderChange={setSelectedProvider}
                    />
                  ) : null}
                </section>

                {builtinProfiles.length === 0 &&
                orgCustomProfiles.length === 0 &&
                !isCustomArtifactsSelection ? (
                  <p className="text-sm text-muted-foreground">
                    No saved profiles for this host OS. Use custom artifacts or manage profiles.
                  </p>
                ) : null}
              </>
            )}
          </div>
        )}

        {step === "offline" && (
          <div className="space-y-4">
            {addOfflineEvidenceToSystem && existingHostSnapshot ? (
              <div className="rounded-lg border bg-muted/30 px-4 py-3 text-sm">
                <span className="text-muted-foreground">Adding evidence to </span>
                <span className="font-medium">
                  {existingHostSnapshot.hostname || existingHostSnapshot.name}
                </span>
              </div>
            ) : null}
            <div
              {...getRootProps()}
              className={cn(
                "border-2 border-dashed rounded-lg p-10 text-center cursor-pointer transition-colors",
                isDragActive ? "border-primary bg-primary/5" : "border-muted-foreground/30",
                offlineUploading && "pointer-events-none opacity-60"
              )}
            >
              <input {...getInputProps()} />
              <Upload className="mx-auto h-10 w-10 text-muted-foreground mb-3" />
              <p className="text-sm text-muted-foreground">
                {addOfflineEvidenceToSystem
                  ? "Drag and drop a collection package for this host, or click to browse"
                  : "Drag and drop collection packages, or click to browse"}
              </p>
              <p className="text-xs text-muted-foreground mt-1">
                .zip, .7z, .tar, .rar, .vbk, disk images (.e01, .vhdx, …)
              </p>
            </div>
            {offlinePackages.length > 0 && (
              <ul className="space-y-3">
                {offlinePackages.map((pkg) => (
                  <li key={pkg.id} className="rounded-lg border p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2 text-sm">
                      <span className="font-medium truncate">{packageFilename(pkg)}</span>
                      <span className="text-xs text-muted-foreground shrink-0">
                        {offlineProgressLabel(pkg, { nowMs })}
                      </span>
                    </div>
                    {OFFLINE_IN_FLIGHT_PHASES.has(pkg.phase) && (
                      <Progress value={offlineOverallProgress(pkg)} className="h-2" />
                    )}
                    {pkg.error && (
                      <p className="text-xs text-destructive">{pkg.error}</p>
                    )}
                    {pkg.phase === "error" && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={offlineUploading}
                        onClick={() => void handleOfflineRetry(pkg)}
                      >
                        Retry
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
            {offlineUploading && (
              <Alert>
                <AlertDescription>
                  Stay on this page while each collection package uploads, unzips, and reads host
                  details. You will review the results on the next step.
                </AlertDescription>
              </Alert>
            )}
          </div>
        )}

        {step === "cloud_bucket" && (
          <CloudBucketBrowseStep
            organizationId={organizationId}
            packages={offlinePackages}
            busy={offlineUploading}
            singleSelect={addOfflineEvidenceToSystem}
            nowMs={nowMs}
            onToggleObject={handleToggleCloudObject}
            onRemovePackage={handleRemoveCloudPackage}
            onRetryPackage={(pkg) => void handleOfflineRetry(pkg)}
          />
        )}

        {step === "offline_confirm" &&
          (addOfflineEvidenceToSystem && existingHostSnapshot ? (
            <OfflineAddEvidenceConfirmStep
              host={existingHostSnapshot}
              packages={offlinePackages}
            />
          ) : (
            <OfflineConfirmStep
              packages={offlinePackages}
              onChange={handleOfflineDetailsChange}
              onSuggestedHostnameChange={handleSuggestedHostnameChange}
            />
          ))}

        {step === "review" && selectedHost && selectedProfileId && (
          <div className="space-y-4 text-sm">
            <div className="rounded-lg border p-4 space-y-2">
              <div>
                <Label>Host</Label>
                <p>{selectedHost.hostname || selectedHost.name}</p>
              </div>
              {startableProviders.length > 1 && (
                <div className="space-y-2">
                  <Label>EDR</Label>
                  <div className="flex flex-wrap gap-2">
                    {startableProviders.map((row) => (
                      <Button
                        key={row.provider}
                        type="button"
                        size="sm"
                        variant={selectedProvider === row.provider ? "default" : "outline"}
                        onClick={() => setSelectedProvider(row.provider)}
                      >
                        {providerDisplayName(row.provider)}
                      </Button>
                    ))}
                  </div>
                  {!selectedProvider && (
                    <p className="text-xs text-muted-foreground">
                      Choose which EDR will run this collection.
                    </p>
                  )}
                </div>
              )}
              <div>
                <Label>Profile</Label>
                <p>
                  {isCustomArtifactsSelection
                    ? `Custom selection (${selectionSummaryCount(
                        selectedArtifactIds,
                        customCollectionPaths
                      )} items)`
                    : selectedProfile?.name ?? selectedProfileId}
                </p>
              </div>
              {isCustomArtifactsSelection ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setSaveProfileOpen(true)}
                >
                  Save as organization profile
                </Button>
              ) : null}
              {collectionPlanPreview?.notice ? (
                <Alert>
                  <AlertDescription>{collectionPlanPreview.notice}</AlertDescription>
                </Alert>
              ) : null}
              <div>
                <Label>Collection plan</Label>
                {planPreviewLoading ? (
                  <p className="text-xs text-muted-foreground">Loading plan…</p>
                ) : collectionPlanPreview?.steps?.length ? (
                  <ul className="list-disc pl-5 text-muted-foreground space-y-1 max-h-48 overflow-y-auto">
                    {collectionPlanPreview.steps.map((planStep, index) => (
                      <li key={`${planStep.label}-${planStep.remote_path}-${index}`}>
                        <span className="text-foreground">{planStep.label}</span>
                        {planStep.status === "unsupported" ? (
                          <span className="block text-xs text-muted-foreground">
                            Skipped{planStep.reason ? `: ${planStep.reason}` : ""}
                          </span>
                        ) : (
                          <span className="block text-xs font-mono break-all">
                            {planStep.remote_path}
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : selectedProfile ? (
                  <ul className="list-disc pl-5 text-muted-foreground">
                    {selectedProfile.artifacts.map((a) => (
                      <li key={a.label}>{a.label}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-muted-foreground">No plan preview available.</p>
                )}
              </div>
              {(selectedHost.edr_online_state || "").toLowerCase() !== "online" && (
                <Alert>
                  <AlertDescription>
                    This host does not appear online. Acquisition may fail until the sensor checks in.
                  </AlertDescription>
                </Alert>
              )}
              <Alert>
                <AlertDescription>
                  The job runs in the background after you confirm. Track progress on the Systems tab.
                </AlertDescription>
              </Alert>
            </div>
          </div>
        )}

        <DialogFooter className="gap-2 sm:gap-0">
          {step !== "source" && (
            <Button
              variant="outline"
              onClick={goBack}
              disabled={submitting || offlineBusy || hasActiveOfflineWork}
            >
              Back
            </Button>
          )}
          {step === "offline" ? (
            <Button
              onClick={() => void handleOfflineUpload()}
              disabled={pendingOfflineCount === 0 || offlineUploading}
            >
              {offlineUploading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Upload
            </Button>
          ) : step === "cloud_bucket" ? (
            <Button
              onClick={() => void handleCloudPull()}
              disabled={pendingOfflineCount === 0 || offlineUploading}
            >
              {offlineUploading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Import selected
            </Button>
          ) : step === "offline_confirm" ? (
            <Button
              onClick={() => void handleOfflineConfirm()}
              disabled={readyOfflineCount === 0 || offlineConfirming}
            >
              {offlineConfirming && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Confirm &amp; start parsing
            </Button>
          ) : step === "review" ? (
            <Button
              onClick={goNext}
              disabled={submitting || (startableProviders.length > 1 && !selectedProvider)}
            >
              {submitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Start acquisition
            </Button>
          ) : (
            <Button onClick={goNext}>Continue</Button>
          )}
        </DialogFooter>
      </DialogContent>
      </Dialog>

      <CollectionProfileManager
        open={profileManagerOpen}
        onOpenChange={setProfileManagerOpen}
        organizationId={organizationId}
        builtinProfiles={builtinProfiles}
        defaultOs={osProfileFilter(selectedHost?.os || preselectedSystemOs || "Windows")}
        onProfilesChanged={() => {
          const os = selectedHost?.os || preselectedSystemOs || "Windows";
          void fetchProfiles(os);
        }}
      />
      <SaveCollectionProfileDialog
        open={saveProfileOpen}
        onOpenChange={setSaveProfileOpen}
        organizationId={organizationId}
        os={osProfileFilter(selectedHost?.os || preselectedSystemOs || "Windows")}
        artifactIds={selectedArtifactIds}
        customPaths={customCollectionPaths}
        onSaved={(publicId) => {
          void fetchProfiles(selectedHost?.os || preselectedSystemOs || "Windows");
          setSelectedProfileId(publicId);
          setSelectedArtifactIds([]);
          setCustomCollectionPaths([]);
        }}
      />

      <AlertDialog open={abandonOpen} onOpenChange={handleAbandonOpenChange}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {addOfflineEvidenceToSystem ? "Leave add evidence?" : "Leave offline upload?"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {addOfflineEvidenceToSystem
                ? "Upload or confirmation is still in progress. Leaving now may leave extraction incomplete on this host."
                : "Uploads are still in progress or staging systems have not been confirmed. Leaving now will remove unconfirmed systems created during this wizard session."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Stay</AlertDialogCancel>
            <AlertDialogAction onClick={() => void confirmAbandonWizard()}>
              Leave and discard
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
