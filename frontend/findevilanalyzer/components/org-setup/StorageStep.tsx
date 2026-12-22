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
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { CheckCircle2, HardDrive, Loader2 } from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import {
  messageFromFailedApiResponse,
  parseApiResponseBody,
} from "@/lib/api-errors";
import { useTestBeforeSave } from "@/hooks/useTestBeforeSave";
import { IntegrationProviderCard } from "@/components/IntegrationProviderCard";
import {
  STORAGE_CATALOG,
  storageSaveEndpoint,
  storageStatusEndpoint,
  storageTestEndpoint,
  type StorageField,
  type StorageProviderEntry,
  type StorageProviderId,
} from "@/lib/storage-catalog";

interface StorageStepProps {
  organizationId: number;
  selectedProvider: StorageProviderId | null;
  onProviderChange: (provider: StorageProviderId | null) => void;
  onBack: () => void;
  onContinue: () => void;
  onSkip: () => void;
  /** Hide wizard navigation (for settings page reuse). */
  embedded?: boolean;
  /**
   * Render only provider tiles (no section chrome / outer grid).
   * Parent supplies IntegrationSection grid (settings page).
   */
  tilesOnly?: boolean;
}

function StorageConfigField({
  field,
  value,
  onChange,
}: {
  field: StorageField;
  value: string;
  onChange: (value: string) => void;
}) {
  const id = `storage-config-${field.key}`;

  if (field.type === "select" && field.options?.length) {
    return (
      <div className="space-y-2">
        <Label htmlFor={id}>{field.label}</Label>
        <Select value={value || undefined} onValueChange={onChange}>
          <SelectTrigger id={id}>
            <SelectValue placeholder="Select a region" />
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
        value={value}
        placeholder={field.placeholder}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}

function StorageSetupDialog({
  entry,
  organizationId,
  open,
  onOpenChange,
  onSaved,
}: {
  entry: StorageProviderEntry;
  organizationId: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved: (providerId: StorageProviderId) => void;
}) {
  const { toast } = useToast();
  const [config, setConfig] = useState<Record<string, string>>({});
  const [credentials, setCredentials] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);

  const computeFingerprint = useCallback(() => {
    const configPart = JSON.stringify(config);
    const credPart = JSON.stringify(credentials);
    return `${entry.id}|${configPart}|${credPart}`;
  }, [entry.id, config, credentials]);

  const { testing, canSave, resetTest, runTest } = useTestBeforeSave({
    computeFingerprint,
  });

  useEffect(() => {
    if (!open) return;
    setConfig({});
    setCredentials({});
    resetTest();
  }, [open, entry.id, resetTest]);

  useEffect(() => {
    if (!open) return;
    void (async () => {
      try {
        const res = await apiFetch(storageStatusEndpoint(organizationId));
        if (!res.ok) return;
        const data = await res.json();
        if (data.configured && data.provider === entry.id && data.config) {
          setConfig(data.config as Record<string, string>);
        }
      } catch {
        /* ignore */
      }
    })();
  }, [open, entry.id, organizationId]);

  useEffect(() => {
    resetTest();
  }, [config, credentials, resetTest]);

  const buildPayload = () => ({
    provider: entry.id,
    config,
    credentials,
  });

  const handleTest = async () => {
    await runTest(async () => {
      const res = await apiFetch(storageTestEndpoint(organizationId), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildPayload()),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{ ok?: boolean; error?: string; detail?: string }>(text);
      if (!res.ok || !parsed.parseOk) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Connection test failed")
        );
      }
      if (!parsed.data.ok) {
        throw new Error(parsed.data.error ?? "Connection test failed");
      }
      toast({
        title: "Connection OK",
        description: parsed.data.detail ?? "Storage test succeeded.",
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
      const res = await apiFetch(storageSaveEndpoint(organizationId), {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildPayload()),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{ error?: string }>(text);
      if (!res.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Failed to save storage")
        );
      }
      toast({ title: "Saved", description: `${entry.name} configured successfully.` });
      onSaved(entry.id);
      onOpenChange(false);
    } catch (e) {
      toast({
        title: "Save failed",
        description: e instanceof Error ? e.message : "Could not save storage.",
        variant: "destructive",
      });
    } finally {
      setSaving(false);
    }
  };

  if (!entry.available) {
    return (
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{entry.name}</DialogTitle>
            <DialogDescription>
              {entry.name} is coming soon. You can configure it later from organization
              Settings.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" onClick={() => onOpenChange(false)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    );
  }

  const DialogIcon = entry.icon;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <div className="flex items-center gap-3">
            <div className="flex size-10 shrink-0 items-center justify-center rounded-xl border border-border/60 bg-background/60 shadow-sm">
              <DialogIcon className="size-5" />
            </div>
            <div className="space-y-0.5">
              <DialogTitle>Configure {entry.name}</DialogTitle>
              <DialogDescription>{entry.description}</DialogDescription>
            </div>
          </div>
        </DialogHeader>
        <div className="max-h-[60vh] space-y-4 overflow-y-auto py-2">
          {entry.configFields.map((field) => (
            <StorageConfigField
              key={field.key}
              field={field}
              value={config[field.key] ?? ""}
              onChange={(value) =>
                setConfig((prev) => ({ ...prev, [field.key]: value }))
              }
            />
          ))}
          {entry.credentialFields.map((field) => (
            <div key={field.key} className="space-y-2">
              <Label htmlFor={`storage-cred-${field.key}`}>{field.label}</Label>
              {field.type === "textarea" ? (
                <Textarea
                  id={`storage-cred-${field.key}`}
                  value={credentials[field.key] ?? ""}
                  onChange={(e) =>
                    setCredentials((prev) => ({ ...prev, [field.key]: e.target.value }))
                  }
                  rows={4}
                />
              ) : (
                <Input
                  id={`storage-cred-${field.key}`}
                  type={field.type === "password" ? "password" : "text"}
                  value={credentials[field.key] ?? ""}
                  onChange={(e) =>
                    setCredentials((prev) => ({ ...prev, [field.key]: e.target.value }))
                  }
                />
              )}
            </div>
          ))}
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

export function StorageStep({
  organizationId,
  onProviderChange,
  onBack,
  onContinue,
  onSkip,
  embedded = false,
  tilesOnly = false,
}: StorageStepProps) {
  const [configuredProvider, setConfiguredProvider] = useState<StorageProviderId | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [dialogProviderId, setDialogProviderId] = useState<StorageProviderId | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const res = await apiFetch(storageStatusEndpoint(organizationId));
        if (res.ok) {
          const data = await res.json();
          if (data.configured && data.provider) {
            setConfiguredProvider(data.provider as StorageProviderId);
            onProviderChange(data.provider as StorageProviderId);
          }
        }
      } catch {
        /* ignore */
      }
    })();
  }, [organizationId, onProviderChange]);

  const dialogEntry = useMemo(
    () => STORAGE_CATALOG.find((e) => e.id === dialogProviderId),
    [dialogProviderId]
  );

  const openDialog = (id: StorageProviderId) => {
    if (!STORAGE_CATALOG.find((e) => e.id === id)?.available) return;
    setDialogProviderId(id);
    setDialogOpen(true);
  };

  const handleDialogChange = (open: boolean) => {
    setDialogOpen(open);
    if (!open) setDialogProviderId(null);
  };

  const tiles = STORAGE_CATALOG.map((entry) => {
    const isConfigured = configuredProvider === entry.id;
    const status = !entry.available
      ? ("unavailable" as const)
      : isConfigured
        ? ("configured" as const)
        : ("not_connected" as const);
    return (
      <IntegrationProviderCard
        key={entry.id}
        name={entry.name}
        description={entry.description}
        icon={entry.icon}
        status={status}
        idleActionLabel="Set up"
        onAction={() => openDialog(entry.id)}
      />
    );
  });

  const dialog = dialogEntry ? (
    <StorageSetupDialog
      entry={dialogEntry}
      organizationId={organizationId}
      open={dialogOpen}
      onOpenChange={handleDialogChange}
      onSaved={(id) => {
        setConfiguredProvider(id);
        onProviderChange(id);
      }}
    />
  ) : null;

  const configuredEntry = useMemo(
    () => STORAGE_CATALOG.find((e) => e.id === configuredProvider),
    [configuredProvider]
  );

  if (tilesOnly) {
    return (
      <>
        {tiles}
        {dialog}
      </>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      {!embedded && (
        <div className="flex flex-col gap-2">
          <h2 className="text-2xl font-semibold tracking-tight">
            Choose where to store collections
          </h2>
          <p className="text-sm text-muted-foreground">
            Optional — connect your own cloud bucket for forensic data, or skip to use managed
            platform storage.
          </p>
        </div>
      )}

      {!embedded && (
        <div className="flex items-center gap-3 rounded-lg border border-border/60 bg-muted/25 px-4 py-3 text-sm">
          {configuredEntry ? (
            <>
              <CheckCircle2 className="size-4 shrink-0 text-primary" />
              <span className="text-foreground">
                Collections will be stored in{" "}
                <strong className="font-medium">{configuredEntry.name}</strong>. You can change this
                anytime in organization Settings.
              </span>
            </>
          ) : (
            <>
              <HardDrive className="size-4 shrink-0 text-muted-foreground" />
              <span className="text-muted-foreground">
                Platform storage is ready by default if you skip this step.
              </span>
            </>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">{tiles}</div>

      {dialog}

      {!embedded && (
        <div className="mt-2 flex items-center justify-between border-t border-border/60 pt-5">
          <Button type="button" variant="ghost" onClick={onBack}>
            Back
          </Button>
          <div className="flex gap-2">
            <Button type="button" variant="outline" onClick={onSkip}>
              Skip for now
            </Button>
            <Button type="button" onClick={onContinue}>
              Continue
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
