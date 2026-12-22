"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Button } from "@/components/ui/button";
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Loader2, Plus, Trash2 } from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import {
  messageFromFailedApiResponse,
  parseApiResponseBody,
} from "@/lib/api-errors";
import { useTestBeforeSave } from "@/hooks/useTestBeforeSave";
import { IntegrationSection } from "@/components/IntegrationProviderCard";
import {
  INTAKE_CATALOG,
  INTAKE_READ_ONLY_NOTE,
  getIntakeProviderById,
  intakeBucketDetailEndpoint,
  intakeBucketsEndpoint,
  intakeTestEndpoint,
  type IntakeBucketRow,
  type IntakeProviderEntry,
  type IntakeProviderId,
} from "@/lib/intake-catalog";
import type { StorageField } from "@/lib/storage-catalog";

interface OrganizationIntakeSettingsProps {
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
        <Select value={value || undefined} onValueChange={onChange}>
          <SelectTrigger id={id}>
            <SelectValue placeholder="Select" />
          </SelectTrigger>
          <SelectContent>
            {field.options.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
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

function IntakeSetupDialog({
  entry,
  organizationId,
  open,
  onOpenChange,
  onSaved,
}: {
  entry: IntakeProviderEntry;
  organizationId: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [name, setName] = useState("");
  const [config, setConfig] = useState<Record<string, string>>({});
  const [credentials, setCredentials] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);

  const computeFingerprint = useCallback(() => {
    return `${entry.id}|${name}|${JSON.stringify(config)}|${JSON.stringify(credentials)}`;
  }, [entry.id, name, config, credentials]);

  const { testing, canSave, resetTest, runTest } = useTestBeforeSave({
    computeFingerprint,
  });

  useEffect(() => {
    if (!open) return;
    setName("");
    setConfig(entry.id === "gcp_gcs" ? { region: "auto" } : {});
    setCredentials({});
    resetTest();
  }, [open, entry.id, resetTest]);

  useEffect(() => {
    resetTest();
  }, [name, config, credentials, resetTest]);

  const buildPayload = () => ({
    name,
    provider: entry.id,
    config,
    credentials,
  });

  const handleTest = async () => {
    await runTest(async () => {
      const res = await apiFetch(intakeTestEndpoint(organizationId), {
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
        description: parsed.data.detail ?? "Read-only probe succeeded.",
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
    setSaving(true);
    try {
      const res = await apiFetch(intakeBucketsEndpoint(organizationId), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildPayload()),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{ error?: string }>(text);
      if (!res.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Failed to save intake bucket")
        );
      }
      toast({ title: "Saved", description: `${entry.name} intake bucket added.` });
      onSaved();
      onOpenChange(false);
    } catch (e) {
      toast({
        title: "Save failed",
        description: e instanceof Error ? e.message : "Could not save.",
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
          <DialogTitle>Add {entry.name} intake bucket</DialogTitle>
          <DialogDescription>
            {entry.description}. {INTAKE_READ_ONLY_NOTE}
          </DialogDescription>
        </DialogHeader>
        <div className="max-h-[60vh] space-y-4 overflow-y-auto py-2">
          <div className="space-y-2">
            <Label htmlFor="intake-name">Display name</Label>
            <Input
              id="intake-name"
              value={name}
              placeholder="contoso-intake"
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          {entry.configFields.map((field) => (
            <FieldControl
              key={field.key}
              field={field}
              idPrefix="intake-config"
              value={config[field.key] ?? ""}
              onChange={(value) => setConfig((prev) => ({ ...prev, [field.key]: value }))}
            />
          ))}
          {entry.credentialFields.map((field) => (
            <FieldControl
              key={field.key}
              field={field}
              idPrefix="intake-cred"
              value={credentials[field.key] ?? ""}
              onChange={(value) =>
                setCredentials((prev) => ({ ...prev, [field.key]: value }))
              }
            />
          ))}
          <p className="text-sm text-muted-foreground">{INTAKE_READ_ONLY_NOTE}</p>
        </div>
        <DialogFooter className="gap-2 sm:justify-between">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" onClick={handleTest} disabled={testing}>
              {testing && <Loader2 className="mr-2 size-4 animate-spin" />}
              Test connection
            </Button>
            <Button type="button" onClick={handleSave} disabled={!canSave || saving}>
              {saving && <Loader2 className="mr-2 size-4 animate-spin" />}
              Save
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function OrganizationIntakeSettings({
  organizationId,
}: OrganizationIntakeSettingsProps) {
  const { toast } = useToast();
  const [buckets, setBuckets] = useState<IntakeBucketRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [dialogProviderId, setDialogProviderId] = useState<IntakeProviderId | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const bucketRes = await apiFetch(intakeBucketsEndpoint(organizationId));
      if (bucketRes.ok) {
        const data = await bucketRes.json();
        setBuckets((data.results ?? []) as IntakeBucketRow[]);
      }
    } finally {
      setLoading(false);
    }
  }, [organizationId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const dialogEntry = useMemo(
    () => (dialogProviderId ? getIntakeProviderById(dialogProviderId) : undefined),
    [dialogProviderId]
  );

  const openAdd = (id: IntakeProviderId) => {
    setDialogProviderId(id);
    setDialogOpen(true);
  };

  const handleDelete = async (bucketId: number) => {
    const res = await apiFetch(intakeBucketDetailEndpoint(organizationId, bucketId), {
      method: "DELETE",
    });
    if (!res.ok) {
      toast({
        title: "Delete failed",
        description: "Could not remove intake bucket.",
        variant: "destructive",
      });
      return;
    }
    toast({ title: "Removed", description: "Intake bucket deleted." });
    void refresh();
  };

  return (
    <IntegrationSection
      title="Cloud-bucket intake"
      description="Connect read-only client evidence buckets (OCI, AWS S3, GCP, or Azure Blob) for import in the Acquire workflow."
    >
      <div className="col-span-full space-y-4" data-testid="intake-settings">
        <p className="text-sm text-muted-foreground">
          {INTAKE_READ_ONLY_NOTE} Connected buckets appear under{" "}
          <span className="font-medium text-foreground">Acquire → Import from cloud bucket</span>.
        </p>

        {loading ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" /> Loading intake buckets…
          </div>
        ) : buckets.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No intake buckets yet. Add one to browse and import client collections from Acquire.
          </p>
        ) : (
          <ul className="space-y-2">
            {buckets.map((bucket) => (
              <li
                key={bucket.id}
                className="flex flex-wrap items-center justify-between gap-2 border-b border-border py-2"
              >
                <div>
                  <div className="font-medium">
                    {bucket.name || bucket.provider_display || bucket.provider}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {bucket.provider_display || bucket.provider}
                    {bucket.config?.bucket ? ` · ${bucket.config.bucket}` : ""}
                    {bucket.config?.prefix ? ` · prefix: ${bucket.config.prefix}` : ""}
                  </div>
                </div>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => handleDelete(bucket.id)}
                  aria-label="Delete intake bucket"
                >
                  <Trash2 className="size-4" />
                </Button>
              </li>
            ))}
          </ul>
        )}

        <div className="flex flex-wrap gap-2">
          {INTAKE_CATALOG.filter((e) => e.available).map((entry) => (
            <Button
              key={entry.id}
              type="button"
              variant="outline"
              size="sm"
              onClick={() => openAdd(entry.id)}
            >
              <Plus className="mr-1 size-4" />
              Add {entry.name}
            </Button>
          ))}
        </div>
      </div>

      {dialogEntry ? (
        <IntakeSetupDialog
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
