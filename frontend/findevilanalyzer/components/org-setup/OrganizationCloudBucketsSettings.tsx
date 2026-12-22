"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Loader2, Trash2 } from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import {
  messageFromFailedApiResponse,
  parseApiResponseBody,
} from "@/lib/api-errors";
import { useTestBeforeSave } from "@/hooks/useTestBeforeSave";
import {
  IntegrationProviderCard,
  IntegrationSection,
} from "@/components/IntegrationProviderCard";
import { cloudBucketProviderTileStatus } from "@/lib/cloud-bucket-provider-tile-status";
import {
  CLOUD_BUCKET_CATALOG,
  CLOUD_BUCKET_READ_ONLY_NOTE,
  cloudBucketDetailEndpoint,
  cloudBucketSetActiveStorageEndpoint,
  cloudBucketsEndpoint,
  cloudBucketTestEndpoint,
  getCloudBucketProviderById,
  type CloudBucketProviderEntry,
  type CloudBucketProviderId,
  type CloudBucketRow,
} from "@/lib/cloud-buckets-catalog";
import type { StorageField } from "@/lib/storage-catalog";

interface OrganizationCloudBucketsSettingsProps {
  organizationId: number;
}

function FieldControl({
  field,
  value,
  onChange,
  idPrefix,
}: {
  field: StorageField;
  value: string;
  onChange: (value: string) => void;
  idPrefix: string;
}) {
  const id = `${idPrefix}-${field.key}`;
  if (field.type === "select" && field.options?.length) {
    return (
      <div className="space-y-2">
        <Label htmlFor={id}>{field.label}</Label>
        <select
          id={id}
          className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-sm"
          value={value || ""}
          onChange={(e) => onChange(e.target.value)}
        >
          <option value="">Select</option>
          {field.options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </div>
    );
  }
  if (field.type === "textarea") {
    return (
      <div className="space-y-2">
        <Label htmlFor={id}>{field.label}</Label>
        <textarea
          id={id}
          className="min-h-[100px] w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm"
          value={value}
          placeholder={field.placeholder}
          onChange={(e) => onChange(e.target.value)}
        />
      </div>
    );
  }
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{field.label}</Label>
      <Input
        id={id}
        type={field.type === "password" ? "password" : "text"}
        value={value}
        placeholder={field.placeholder}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}

function bucketLocationLabel(bucket: CloudBucketRow): string {
  const cfg = bucket.config ?? {};
  if (bucket.provider === "azure_blob") {
    const parts = [cfg.account_name, cfg.container].filter(Boolean);
    return parts.join(" / ");
  }
  const base = cfg.bucket || cfg.container || "";
  const prefix = cfg.prefix ? ` · prefix: ${cfg.prefix}` : "";
  return `${base}${prefix}`.trim();
}

function CloudBucketSetupDialog({
  entry,
  organizationId,
  open,
  onOpenChange,
  onSaved,
}: {
  entry: CloudBucketProviderEntry;
  organizationId: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [name, setName] = useState("");
  const [config, setConfig] = useState<Record<string, string>>({});
  const [credentials, setCredentials] = useState<Record<string, string>>({});
  const [allowStorage, setAllowStorage] = useState(true);
  const [allowIntake, setAllowIntake] = useState(false);
  const [setActiveStorage, setSetActiveStorage] = useState(false);
  const [saving, setSaving] = useState(false);

  const computeFingerprint = useCallback(() => {
    return `${entry.id}|${name}|${allowStorage}|${allowIntake}|${JSON.stringify(config)}|${JSON.stringify(credentials)}`;
  }, [entry.id, name, allowStorage, allowIntake, config, credentials]);

  const { testing, canSave, resetTest, runTest } = useTestBeforeSave({
    computeFingerprint,
  });

  useEffect(() => {
    if (!open) return;
    setName("");
    setConfig(entry.id === "gcp_gcs" ? { region: "auto" } : {});
    setCredentials({});
    setAllowStorage(true);
    setAllowIntake(false);
    setSetActiveStorage(true);
    resetTest();
  }, [open, entry.id, resetTest]);

  useEffect(() => {
    resetTest();
  }, [name, config, credentials, allowStorage, allowIntake, resetTest]);

  const buildPayload = () => ({
    name,
    provider: entry.id,
    config,
    credentials,
    allow_storage: allowStorage,
    allow_intake: allowIntake,
    is_active_storage: allowStorage && setActiveStorage,
  });

  const handleTest = async () => {
    await runTest(async () => {
      const res = await apiFetch(cloudBucketTestEndpoint(organizationId), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildPayload()),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{ ok?: boolean; error?: string; detail?: string }>(text);
      if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Connection test failed")
        );
      }
      toast({
        title: "Connection OK",
        description: parsed.data.detail ?? "Probe succeeded.",
      });
    }).catch((e) => {
      toast({
        title: "Connection test failed",
        description: e instanceof Error ? e.message : "Could not connect.",
        variant: "destructive",
      });
      throw e;
    });
  };

  const handleSave = async () => {
    if (!allowStorage && !allowIntake) {
      toast({
        title: "Choose a use",
        description: "Enable evidence storage and/or Acquire import for this bucket.",
        variant: "destructive",
      });
      return;
    }
    setSaving(true);
    try {
      const res = await apiFetch(cloudBucketsEndpoint(organizationId), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildPayload()),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{ error?: string }>(text);
      if (!res.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Failed to save cloud bucket")
        );
      }
      toast({ title: "Saved", description: `${entry.name} bucket added.` });
      onSaved();
      onOpenChange(false);
    } catch (e) {
      toast({
        title: "Save failed",
        description: e instanceof Error ? e.message : "Could not save bucket.",
        variant: "destructive",
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Add {entry.name}</DialogTitle>
          <DialogDescription>{entry.description}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-2">
          <div className="space-y-2">
            <Label htmlFor="cloud-bucket-name">Display name (optional)</Label>
            <Input
              id="cloud-bucket-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Contoso evidence"
            />
          </div>
          <div className="space-y-3 rounded-lg border border-border/60 p-3">
            <p className="text-sm font-medium">Uses for this bucket</p>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={allowStorage} onCheckedChange={(v) => setAllowStorage(v === true)} />
              Store forensic collections (write credentials)
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={allowIntake} onCheckedChange={(v) => setAllowIntake(v === true)} />
              Acquire import (read-only list/head/get)
            </label>
            {allowStorage ? (
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  checked={setActiveStorage}
                  onCheckedChange={(v) => setSetActiveStorage(v === true)}
                />
                Set as active storage destination for new collections
              </label>
            ) : null}
            <p className="text-xs text-muted-foreground">{CLOUD_BUCKET_READ_ONLY_NOTE}</p>
          </div>
          {entry.configFields.map((field) => (
            <FieldControl
              key={field.key}
              field={field}
              idPrefix="cloud-config"
              value={config[field.configKey ? field.key : field.key] ?? ""}
              onChange={(value) =>
                setConfig((prev) => ({ ...prev, [field.configKey ? field.key : field.key]: value }))
              }
            />
          ))}
          {entry.credentialFields.map((field) => (
            <FieldControl
              key={field.key}
              field={field}
              idPrefix="cloud-cred"
              value={credentials[field.key] ?? ""}
              onChange={(value) => setCredentials((prev) => ({ ...prev, [field.key]: value }))}
            />
          ))}
        </div>
        <DialogFooter className="gap-2 sm:gap-0">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="button" variant="secondary" disabled={testing} onClick={() => void handleTest()}>
            {testing ? <Loader2 className="mr-2 size-4 animate-spin" /> : null}
            Test connection
          </Button>
          <Button type="button" disabled={!canSave || saving} onClick={() => void handleSave()}>
            {saving ? <Loader2 className="mr-2 size-4 animate-spin" /> : null}
            Save
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function OrganizationCloudBucketsSettings({
  organizationId,
}: OrganizationCloudBucketsSettingsProps) {
  const { toast } = useToast();
  const [buckets, setBuckets] = useState<CloudBucketRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [dialogProviderId, setDialogProviderId] = useState<CloudBucketProviderId | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch(cloudBucketsEndpoint(organizationId));
      const text = await res.text();
      const parsed = parseApiResponseBody<{ results?: CloudBucketRow[] }>(text);
      if (!res.ok || !parsed.parseOk) {
        throw new Error("Failed to load cloud buckets");
      }
      setBuckets(parsed.data.results ?? []);
    } finally {
      setLoading(false);
    }
  }, [organizationId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const dialogEntry = useMemo(
    () => (dialogProviderId ? getCloudBucketProviderById(dialogProviderId) : undefined),
    [dialogProviderId]
  );

  const configuredProviderIds = useMemo(() => {
    const ids = new Set<CloudBucketProviderId>();
    for (const bucket of buckets) {
      ids.add(bucket.provider);
    }
    return ids;
  }, [buckets]);

  const openAddDialog = (providerId: CloudBucketProviderId) => {
    const entry = getCloudBucketProviderById(providerId);
    if (!entry?.available) return;
    setDialogProviderId(providerId);
    setDialogOpen(true);
  };

  const handleDelete = async (bucketId: number) => {
    const res = await apiFetch(cloudBucketDetailEndpoint(organizationId, bucketId), {
      method: "DELETE",
    });
    if (!res.ok) {
      toast({
        title: "Delete failed",
        description: "Could not remove cloud bucket.",
        variant: "destructive",
      });
      return;
    }
    toast({ title: "Removed", description: "Cloud bucket deleted." });
    void refresh();
  };

  const handleSetActive = async (bucketId: number) => {
    const res = await apiFetch(cloudBucketSetActiveStorageEndpoint(organizationId, bucketId), {
      method: "POST",
    });
    const text = await res.text();
    const parsed = parseApiResponseBody<{ error?: string }>(text);
    if (!res.ok) {
      toast({
        title: "Could not update",
        description: messageFromFailedApiResponse(res.status, text, parsed, "Update failed"),
        variant: "destructive",
      });
      return;
    }
    toast({ title: "Active storage updated", description: "New collections will use this bucket." });
    void refresh();
  };

  return (
    <IntegrationSection
      title="Cloud buckets"
      description="Connect one or more buckets per provider. Use them for evidence storage, Acquire import, or both. Platform storage applies when no active write destination is set."
    >
      <div className="col-span-full space-y-4" data-testid="cloud-buckets-settings">
        <p className="text-sm text-muted-foreground">
          Import-only buckets stay read-only in code (list, head, get). Active storage buckets receive
          new forensic collections under the standard <span className="font-mono text-xs">find-evil/</span>{" "}
          prefix. Buckets enabled for import appear in{" "}
          <span className="font-medium text-foreground">Acquire → Import from cloud bucket</span>.
        </p>

        {loading ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" /> Loading cloud buckets…
          </div>
        ) : buckets.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No cloud buckets configured yet. Add AWS S3, OCI, Google Cloud, or Azure Blob.
          </p>
        ) : (
          <ul className="space-y-3">
            {buckets.map((bucket) => (
              <li
                key={bucket.id}
                className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-border/60 p-3"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">
                      {bucket.name || bucket.provider_display || bucket.provider}
                    </span>
                    {bucket.allow_storage ? (
                      <Badge variant={bucket.is_active_storage ? "default" : "secondary"}>
                        {bucket.is_active_storage ? "Active storage" : "Storage"}
                      </Badge>
                    ) : null}
                    {bucket.allow_intake ? <Badge variant="outline">Acquire import</Badge> : null}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {bucket.provider_display || bucket.provider}
                    {bucketLocationLabel(bucket) ? ` · ${bucketLocationLabel(bucket)}` : ""}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  {bucket.allow_storage && !bucket.is_active_storage ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => void handleSetActive(bucket.id)}
                    >
                      Set active storage
                    </Button>
                  ) : null}
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => void handleDelete(bucket.id)}
                    aria-label="Delete cloud bucket"
                  >
                    <Trash2 className="size-4" />
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}

      </div>

      {CLOUD_BUCKET_CATALOG.map((entry) => (
        <div key={entry.id} data-testid={`cloud-bucket-provider-${entry.id}`}>
          <IntegrationProviderCard
            name={entry.name}
            description={entry.description}
            icon={entry.icon}
            status={cloudBucketProviderTileStatus(entry.id, {
              loading,
              available: entry.available,
              configuredProviderIds,
            })}
            idleActionLabel="Set up"
            onAction={() => openAddDialog(entry.id)}
          />
        </div>
      ))}

      {dialogEntry ? (
        <CloudBucketSetupDialog
          entry={dialogEntry}
          organizationId={organizationId}
          open={dialogOpen}
          onOpenChange={(open) => {
            setDialogOpen(open);
            if (!open) setDialogProviderId(null);
          }}
          onSaved={() => void refresh()}
        />
      ) : null}
    </IntegrationSection>
  );
}