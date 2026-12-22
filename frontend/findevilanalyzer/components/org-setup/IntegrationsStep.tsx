"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import { CheckCircle2, Loader2, Shield } from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import {
  messageFromFailedApiResponse,
  parseApiResponseBody,
} from "@/lib/api-errors";
import { useTestBeforeSave } from "@/hooks/useTestBeforeSave";
import { IntegrationProviderCard } from "@/components/IntegrationProviderCard";
import {
  INTEGRATION_CATALOG,
  type IntegrationCatalogEntry,
} from "@/lib/integration-catalog";
import { CrowdStrikeFalconIntegrationDialog } from "@/components/CrowdStrikeFalconCaseIntegration";
import { SentinelOneIntegrationDialog } from "@/components/SentinelOneCaseIntegration";
import { VelociraptorIntegrationDialog } from "@/components/VelociraptorCaseIntegration";
import { VirusTotalOsintDialog } from "@/components/VirusTotalOsintIntegration";

interface IntegrationsStepProps {
  organizationId: number;
  connectedIds: string[];
  onConnectedChange: (ids: string[]) => void;
  onBack: () => void;
  onContinue: () => void;
  onSkip: () => void;
}

function IntegrationSetupDialog({
  entry,
  organizationId,
  open,
  onOpenChange,
  onSaved,
}: {
  entry: IntegrationCatalogEntry;
  organizationId: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [values, setValues] = useState<Record<string, string>>({
    api_base_url: "https://api.crowdstrike.com",
    client_id: "",
    client_secret: "",
  });
  const [configured, setConfigured] = useState(false);
  const [saving, setSaving] = useState(false);

  const computeFingerprint = useCallback(() => {
    const parts = entry.fields.map((f) => `${f.key}=${(values[f.key] ?? "").trim()}`);
    return `${entry.id}|${parts.join("|")}|${configured ? "saved" : "new"}`;
  }, [entry, values, configured]);

  const { testing, canSave, resetTest, runTest } = useTestBeforeSave({
    computeFingerprint,
  });

  useEffect(() => {
    if (!open) return;
    resetTest();
    setValues({
      api_base_url: "https://api.crowdstrike.com",
      client_id: "",
      client_secret: "",
    });
  }, [open, entry.id, resetTest]);

  useEffect(() => {
    if (!open || !entry.statusEndpoint) return;
    void (async () => {
      try {
        const res = await apiFetch(entry.statusEndpoint!(organizationId));
        if (res.ok) {
          const data = await res.json();
          setConfigured(Boolean(data.configured));
          if (data.api_base_url) {
            setValues((prev) => ({ ...prev, api_base_url: data.api_base_url }));
          }
        }
      } catch {
        /* ignore */
      }
    })();
  }, [entry, organizationId, open]);

  useEffect(() => {
    resetTest();
  }, [values, resetTest]);

  const handleTest = async () => {
    await runTest(async () => {
      const body: Record<string, string> = {};
      for (const field of entry.fields) {
        const val = (values[field.key] ?? "").trim();
        if (val) body[field.key] = val;
      }
      const res = await apiFetch(entry.testEndpoint(organizationId), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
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
        description: parsed.data.detail ?? "Test succeeded. You can save when ready.",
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
      const body: Record<string, string> = {};
      for (const field of entry.fields) {
        const val = (values[field.key] ?? "").trim();
        if (val) body[field.key] = val;
      }
      const res = await apiFetch(entry.saveEndpoint(organizationId), {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<{ error?: string }>(text);
      if (!res.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Failed to save integration")
        );
      }
      setConfigured(true);
      toast({ title: "Saved", description: `${entry.name} connected successfully.` });
      onSaved();
      onOpenChange(false);
    } catch (e) {
      toast({
        title: "Save failed",
        description: e instanceof Error ? e.message : "Could not save integration.",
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
              This integration is not available yet. You can configure it later from
              organization Settings.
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
              <DialogTitle>Connect {entry.name}</DialogTitle>
              <DialogDescription>{entry.description}</DialogDescription>
            </div>
          </div>
        </DialogHeader>
        <div className="space-y-4 py-2">
          {entry.fields.map((field) => (
            <div key={field.key} className="space-y-2">
              <Label htmlFor={`${entry.id}-${field.key}`}>{field.label}</Label>
              <Input
                id={`${entry.id}-${field.key}`}
                type={field.type === "password" ? "password" : "text"}
                value={values[field.key] ?? ""}
                placeholder={field.placeholder}
                onChange={(e) =>
                  setValues((prev) => ({ ...prev, [field.key]: e.target.value }))
                }
              />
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

export function IntegrationsStep({
  organizationId,
  connectedIds,
  onConnectedChange,
  onBack,
  onContinue,
  onSkip,
}: IntegrationsStepProps) {
  const [dialogOpen, setDialogOpen] = useState(false);
  const [falconDialogOpen, setFalconDialogOpen] = useState(false);
  const [sentinelOneDialogOpen, setSentinelOneDialogOpen] = useState(false);
  const [velociraptorDialogOpen, setVelociraptorDialogOpen] = useState(false);
  const [vtDialogOpen, setVtDialogOpen] = useState(false);
  const [activeId, setActiveId] = useState<string | null>(null);

  const activeEntry = useMemo(
    () => INTEGRATION_CATALOG.find((e) => e.id === activeId),
    [activeId]
  );

  const availableIntegrations = useMemo(
    () => INTEGRATION_CATALOG.filter((entry) => entry.available),
    []
  );
  const upcomingIntegrations = useMemo(
    () => INTEGRATION_CATALOG.filter((entry) => !entry.available),
    []
  );

  const openDialog = (id: string) => {
    if (id === "crowdstrike-falcon" && connectedIds.includes(id)) {
      setFalconDialogOpen(true);
      return;
    }
    if (id === "sentinelone") {
      setSentinelOneDialogOpen(true);
      return;
    }
    if (id === "velociraptor") {
      setVelociraptorDialogOpen(true);
      return;
    }
    if (id === "virustotal") {
      setVtDialogOpen(true);
      return;
    }
    setActiveId(id);
    setDialogOpen(true);
  };

  const handleDialogChange = (open: boolean) => {
    setDialogOpen(open);
    if (!open) setActiveId(null);
  };

  const handleSaved = (id: string) => {
    if (!connectedIds.includes(id)) {
      onConnectedChange([...connectedIds, id]);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <h2 className="text-2xl font-semibold tracking-tight">Connect security tools</h2>
        <p className="text-sm text-muted-foreground">
          Optional — import hosts from EDR/DFIR platforms or enable OSINT hash lookups (VirusTotal).
        </p>
      </div>

      <div className="flex items-center gap-3 rounded-lg border border-border/60 bg-muted/25 px-4 py-3 text-sm">
        {connectedIds.length > 0 ? (
          <>
            <CheckCircle2 className="size-4 shrink-0 text-primary" />
            <span className="text-foreground">
              <strong className="font-medium">
                {connectedIds.length}{" "}
                {connectedIds.length === 1 ? "security tool" : "security tools"}
              </strong>{" "}
              connected. You can add or manage integrations anytime in organization Settings.
            </span>
          </>
        ) : (
          <>
            <Shield className="size-4 shrink-0 text-muted-foreground" />
            <span className="text-muted-foreground">
              You can skip this step and connect EDR, DFIR, or OSINT tools anytime in organization
              Settings.
            </span>
          </>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {availableIntegrations.map((entry) => {
          const isConnected = connectedIds.includes(entry.id);
          return (
            <IntegrationProviderCard
              key={entry.id}
              name={entry.name}
              description={entry.description}
              icon={entry.icon}
              status={isConnected ? "configured" : "not_connected"}
              idleActionLabel="Connect"
              onAction={() => openDialog(entry.id)}
            />
          );
        })}
      </div>

      {upcomingIntegrations.length > 0 && (
        <div className="flex flex-col gap-3 pt-1">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
              More connectors coming soon
            </span>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            {upcomingIntegrations.map((entry) => {
              const Icon = entry.icon;
              return (
                <Card
                  key={entry.id}
                  className="flex h-full flex-col bg-muted/10 opacity-75"
                >
                  <CardHeader className="p-4 pb-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border/60 bg-background/60 shadow-sm">
                        <Icon className="size-4" />
                      </div>
                      <Badge
                        variant="secondary"
                        className="w-fit shrink-0 whitespace-nowrap text-[11px]"
                      >
                        Coming soon
                      </Badge>
                    </div>
                    <CardTitle className="mt-2.5 text-sm font-semibold leading-snug">
                      {entry.name}
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="px-4 pb-4 pt-0">
                    <CardDescription className="text-xs leading-relaxed">
                      {entry.description}
                    </CardDescription>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </div>
      )}

      {activeEntry &&
        !(
          activeEntry.id === "crowdstrike-falcon" &&
          connectedIds.includes("crowdstrike-falcon")
        ) &&
        activeEntry.id !== "virustotal" &&
        activeEntry.id !== "sentinelone" &&
        activeEntry.id !== "velociraptor" && (
        <IntegrationSetupDialog
          entry={activeEntry}
          organizationId={organizationId}
          open={dialogOpen}
          onOpenChange={handleDialogChange}
          onSaved={() => handleSaved(activeEntry.id)}
        />
      )}

      <CrowdStrikeFalconIntegrationDialog
        caseId={String(organizationId)}
        open={falconDialogOpen}
        onOpenChange={setFalconDialogOpen}
        onIntegrationChange={async () => {
          if (!connectedIds.includes("crowdstrike-falcon")) {
            handleSaved("crowdstrike-falcon");
          }
        }}
      />

      <SentinelOneIntegrationDialog
        caseId={String(organizationId)}
        open={sentinelOneDialogOpen}
        onOpenChange={setSentinelOneDialogOpen}
        onIntegrationChange={async () => {
          handleSaved("sentinelone");
        }}
      />

      <VelociraptorIntegrationDialog
        caseId={String(organizationId)}
        open={velociraptorDialogOpen}
        onOpenChange={setVelociraptorDialogOpen}
        onIntegrationChange={async () => {
          handleSaved("velociraptor");
        }}
      />

      <VirusTotalOsintDialog
        organizationId={String(organizationId)}
        open={vtDialogOpen}
        onOpenChange={setVtDialogOpen}
        onIntegrationChange={async () => {
          handleSaved("virustotal");
        }}
      />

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
    </div>
  );
}
