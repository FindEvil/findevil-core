"use client";

import { useCallback, useEffect, useState } from "react";
import type { ComponentType, ReactNode } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Loader2, Unplug } from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import {
  messageFromFailedApiResponse,
  parseApiResponseBody,
} from "@/lib/api-errors";
import { useTestBeforeSave } from "@/hooks/useTestBeforeSave";
import { IntegrationProviderCard } from "@/components/IntegrationProviderCard";

export interface OsintIntegrationStatus {
  configured: boolean;
  provider_id?: string;
  api_base_url?: string;
  api_key_masked?: string;
  enabled?: boolean;
  auto_enrich?: boolean;
  connected_at?: string | null;
  verified_at?: string | null;
  last_error?: string;
  quota_remaining?: number | null;
  quota_reset_at?: string | null;
  rate_limited_until?: string | null;
  updated_at?: string;
  provider_settings?: {
    tier?: string | null;
    community_auto_enrich_override?: boolean;
  };
}

export interface OsintFieldConfig {
  key: string;
  label: string;
  type: "text" | "password" | "url";
  placeholder?: string;
  required?: boolean;
}

export interface OsintProviderCardProps {
  organizationId: string;
  providerId: string;
  name: string;
  description: string;
  icon: ComponentType<{ className?: string }>;
  fields: OsintFieldConfig[];
  /** Legacy VirusTotal endpoint (optional); defaults to unified OSINT routes. */
  useLegacyVirusTotalEndpoints?: boolean;
  /** GreyNoise Community quota: warn and require override for background auto-enrich. */
  communityAutoEnrichGuard?: boolean;
  onIntegrationChange?: () => void | Promise<void>;
  renderExtras?: (ctx: {
    status: OsintIntegrationStatus | null;
    refresh: () => Promise<void>;
  }) => ReactNode;
}

function endpoints(organizationId: string, providerId: string, legacyVt: boolean) {
  if (legacyVt) {
    return {
      status: `/api/organizations/${organizationId}/integrations/virustotal/`,
      test: `/api/organizations/${organizationId}/integrations/virustotal/test/`,
      save: `/api/organizations/${organizationId}/integrations/virustotal/`,
    };
  }
  const base = `/api/organizations/${organizationId}/integrations/osint/${providerId}`;
  return {
    status: `${base}/`,
    test: `${base}/test/`,
    save: `${base}/`,
  };
}

function credentialFingerprint(
  configured: boolean,
  values: Record<string, string>,
  fields: OsintFieldConfig[]
): string {
  return fields
    .map((f) => {
      const v = values[f.key]?.trim() ?? "";
      if (f.type === "password" && configured && !v) {
        return `${f.key}=__saved__`;
      }
      return `${f.key}=${v}`;
    })
    .join("|");
}

export function OsintProviderCard({
  organizationId,
  providerId,
  name,
  description,
  icon,
  fields,
  useLegacyVirusTotalEndpoints = false,
  communityAutoEnrichGuard = false,
  onIntegrationChange,
  renderExtras,
}: OsintProviderCardProps) {
  const [status, setStatus] = useState<OsintIntegrationStatus | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const routes = endpoints(organizationId, providerId, useLegacyVirusTotalEndpoints);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch(routes.status);
      if (res.ok) {
        setStatus((await res.json()) as OsintIntegrationStatus);
      } else {
        setStatus({ configured: false });
      }
    } catch {
      setStatus({ configured: false });
    } finally {
      setLoading(false);
    }
  }, [routes.status]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const configured = Boolean(status?.configured);
  const tileStatus = loading
    ? ("loading" as const)
    : configured
      ? status?.enabled
        ? ("configured" as const)
        : ("not_connected" as const)
      : ("not_connected" as const);

  return (
    <>
      <IntegrationProviderCard
        name={name}
        description={description}
        icon={icon}
        status={tileStatus}
        idleActionLabel="Connect"
        onAction={() => setDialogOpen(true)}
      />
      <OsintProviderDialog
        providerId={providerId}
        name={name}
        description={description}
        fields={fields}
        routes={routes}
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        statusSnapshot={status}
        renderExtras={renderExtras}
        communityAutoEnrichGuard={communityAutoEnrichGuard}
        onIntegrationChange={async () => {
          await refresh();
          await onIntegrationChange?.();
        }}
      />
    </>
  );
}

export function OsintProviderDialog({
  providerId,
  name,
  description,
  fields,
  routes,
  open,
  onOpenChange,
  communityAutoEnrichGuard = false,
  onIntegrationChange,
  statusSnapshot = null,
  renderExtras,
}: {
  providerId: string;
  name: string;
  description: string;
  fields: OsintFieldConfig[];
  routes: { status: string; test: string; save: string };
  open: boolean;
  onOpenChange: (open: boolean) => void;
  communityAutoEnrichGuard?: boolean;
  onIntegrationChange?: () => void | Promise<void>;
  statusSnapshot?: OsintIntegrationStatus | null;
  renderExtras?: OsintProviderCardProps["renderExtras"];
}) {
  const { toast } = useToast();
  const [values, setValues] = useState<Record<string, string>>({});
  const [configured, setConfigured] = useState(false);
  const [masked, setMasked] = useState<string | undefined>();
  const [enabled, setEnabled] = useState(false);
  const [autoEnrich, setAutoEnrich] = useState(false);
  const [lastError, setLastError] = useState<string | null>(null);
  const [quotaRemaining, setQuotaRemaining] = useState<number | null | undefined>();
  const [saving, setSaving] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusDetail, setStatusDetail] = useState<OsintIntegrationStatus | null>(
    statusSnapshot
  );
  const [providerTier, setProviderTier] = useState<string | null>(null);

  const isCommunityTier =
    communityAutoEnrichGuard && (providerTier === "community" || providerTier === null);

  const refreshStatus = useCallback(async () => {
    const res = await apiFetch(routes.status);
    if (res.ok) {
      const data = (await res.json()) as OsintIntegrationStatus;
      setStatusDetail(data);
      setProviderTier(data.provider_settings?.tier ?? null);
      setConfigured(Boolean(data.configured));
      setMasked(data.api_key_masked);
      setEnabled(Boolean(data.enabled));
      setAutoEnrich(Boolean(data.auto_enrich));
      setLastError(data.last_error ?? null);
      setQuotaRemaining(data.quota_remaining);
    }
  }, [routes.status]);

  const computeFingerprint = useCallback(
    () => credentialFingerprint(configured, values, fields),
    [configured, values, fields]
  );
  const { testing, canSave, resetTest, runTest } = useTestBeforeSave({
    computeFingerprint,
  });

  useEffect(() => {
    if (!open) return;
    resetTest();
    setError(null);
    const blank: Record<string, string> = {};
    for (const f of fields) {
      blank[f.key] = f.placeholder ?? "";
    }
    setValues(blank);
    void (async () => {
      try {
        const res = await apiFetch(routes.status);
        if (res.ok) {
          const data = (await res.json()) as OsintIntegrationStatus;
          setConfigured(Boolean(data.configured));
          setMasked(data.api_key_masked);
          setEnabled(Boolean(data.enabled));
          setAutoEnrich(Boolean(data.auto_enrich));
          setLastError(data.last_error ?? null);
          setQuotaRemaining(data.quota_remaining);
          setStatusDetail(data);
          setProviderTier(data.provider_settings?.tier ?? null);
          setValues((prev) => ({
            ...prev,
            ...(data.api_base_url ? { api_base_url: data.api_base_url } : {}),
          }));
        }
      } catch {
        /* ignore */
      }
    })();
  }, [open, routes.status, fields, resetTest]);

  useEffect(() => {
    resetTest();
  }, [values, resetTest]);

  const buildBody = (includeToggles: boolean, opts?: { communityOverride?: boolean }) => {
    const body: Record<string, string | boolean> = {};
    for (const f of fields) {
      const v = values[f.key]?.trim() ?? "";
      if (f.type === "password" && !v) continue;
      if (v) body[f.key] = v;
    }
    if (includeToggles) {
      body.enabled = enabled;
      body.auto_enrich = autoEnrich;
      if (opts?.communityOverride) {
        body.community_auto_enrich_override = true;
      }
    }
    return body;
  };

  const confirmCommunityAutoEnrich = () =>
    window.confirm(
      "Community GreyNoise keys are limited to about 50 lookups per week. Background auto-enrich can exhaust that quota quickly. Enable anyway?"
    );

  const handleTest = async () => {
    setError(null);
    try {
      await runTest(async () => {
        const res = await apiFetch(routes.test, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(buildBody(false)),
        });
        const text = await res.text();
        const parsed = parseApiResponseBody<{
          ok?: boolean;
          detail?: string;
          error?: string;
        }>(text);
        if (!res.ok || !parsed.parseOk || !parsed.data.ok) {
          throw new Error(
            messageFromFailedApiResponse(
              res.status,
              text,
              parsed,
              "OSINT connection test failed"
            )
          );
        }
        toast({
          title: `${name} key OK`,
          description: parsed.data.detail || "API key accepted.",
        });
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Test failed");
    }
  };

  const handleSave = async () => {
    if (!canSave) return;
    if (
      communityAutoEnrichGuard &&
      autoEnrich &&
      (isCommunityTier || !configured) &&
      !confirmCommunityAutoEnrich()
    ) {
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const res = await apiFetch(routes.save, {
        method: configured ? "PATCH" : "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          buildBody(true, {
            communityOverride:
              communityAutoEnrichGuard &&
              autoEnrich &&
              (isCommunityTier || !configured),
          })
        ),
      });
      const text = await res.text();
      const parsed = parseApiResponseBody<OsintIntegrationStatus>(text);
      if (!res.ok || !parsed.parseOk) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Save failed")
        );
      }
      toast({ title: `${name} connected` });
      setConfigured(true);
      setMasked(parsed.data.api_key_masked);
      setEnabled(Boolean(parsed.data.enabled));
      setAutoEnrich(Boolean(parsed.data.auto_enrich));
      setLastError(parsed.data.last_error ?? null);
      for (const f of fields) {
        if (f.type === "password") {
          setValues((prev) => ({ ...prev, [f.key]: "" }));
        }
      }
      await onIntegrationChange?.();
      onOpenChange(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setSaving(false);
    }
  };

  const handleTogglePatch = async (patch: {
    enabled?: boolean;
    auto_enrich?: boolean;
    community_auto_enrich_override?: boolean;
  }) => {
    if (!configured) return;
    try {
      const res = await apiFetch(routes.save, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      if (!res.ok) {
        const text = await res.text();
        const parsed = parseApiResponseBody(text);
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Update failed")
        );
      }
      const data = (await res.json()) as OsintIntegrationStatus;
      setEnabled(Boolean(data.enabled));
      setAutoEnrich(Boolean(data.auto_enrich));
    } catch (e) {
      toast({
        variant: "destructive",
        title: "Could not update OSINT settings",
        description: e instanceof Error ? e.message : "Update failed",
      });
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    setError(null);
    try {
      const res = await apiFetch(routes.save, { method: "DELETE" });
      if (!res.ok && res.status !== 204) {
        const text = await res.text();
        const parsed = parseApiResponseBody(text);
        throw new Error(
          messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Disconnect failed"
          )
        );
      }
      toast({ title: `${name} disconnected` });
      setConfigured(false);
      await onIntegrationChange?.();
      onOpenChange(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Disconnect failed");
    } finally {
      setDisconnecting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{name} (OSINT)</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-2">
          {error ? (
            <Alert variant="destructive">
              <AlertTitle>Error</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          {lastError ? (
            <Alert variant="destructive">
              <AlertTitle>Last error</AlertTitle>
              <AlertDescription>{lastError}</AlertDescription>
            </Alert>
          ) : null}
          {quotaRemaining != null ? (
            <p className="text-muted-foreground text-sm">
              Quota remaining: {quotaRemaining}
            </p>
          ) : null}
          {fields.map((field) => (
            <div className="space-y-2" key={field.key}>
              <Label htmlFor={`osint-${providerId}-${field.key}`}>{field.label}</Label>
              <Input
                id={`osint-${providerId}-${field.key}`}
                type={field.type === "password" ? "password" : "text"}
                autoComplete="off"
                value={values[field.key] ?? ""}
                onChange={(e) =>
                  setValues((prev) => ({ ...prev, [field.key]: e.target.value }))
                }
                placeholder={
                  field.type === "password" && configured && masked
                    ? `Saved key ${masked} — leave blank to keep`
                    : field.placeholder
                }
              />
            </div>
          ))}
          <div className="flex items-center justify-between gap-4 rounded-md border p-3">
            <div className="space-y-0.5">
              <Label htmlFor={`osint-enabled-${providerId}`}>Enabled</Label>
              <p className="text-muted-foreground text-xs">
                Allow outbound lookups for this provider (opt-in).
              </p>
            </div>
            <Switch
              id={`osint-enabled-${providerId}`}
              checked={enabled}
              disabled={!configured && !canSave}
              onCheckedChange={(v) => {
                setEnabled(v);
                if (configured) void handleTogglePatch({ enabled: v });
              }}
            />
          </div>
          {communityAutoEnrichGuard && isCommunityTier ? (
            <Alert>
              <AlertTitle>Community quota (~50 lookups/week)</AlertTitle>
              <AlertDescription>
                Lookups are cached for 48 hours. Keep auto-enrich off unless you accept
                burning weekly quota on background jobs.
              </AlertDescription>
            </Alert>
          ) : null}
          <div className="flex items-center justify-between gap-4 rounded-md border p-3">
            <div className="space-y-0.5">
              <Label htmlFor={`osint-auto-${providerId}`}>Auto-enrich</Label>
              <p className="text-muted-foreground text-xs">
                Enrich IOCs automatically during workflows (default is on-demand).
              </p>
            </div>
            <Switch
              id={`osint-auto-${providerId}`}
              checked={autoEnrich}
              disabled={!configured}
              onCheckedChange={(v) => {
                if (
                  v &&
                  communityAutoEnrichGuard &&
                  isCommunityTier &&
                  !confirmCommunityAutoEnrich()
                ) {
                  return;
                }
                setAutoEnrich(v);
                if (configured) {
                  void handleTogglePatch({
                    auto_enrich: v,
                    ...(v && communityAutoEnrichGuard && isCommunityTier
                      ? { community_auto_enrich_override: true }
                      : {}),
                  });
                }
              }}
            />
          </div>
          {renderExtras
            ? renderExtras({
                status: statusDetail,
                refresh: refreshStatus,
              })
            : null}
        </div>
        <DialogFooter className="flex-col gap-2 sm:flex-row sm:justify-between">
          {configured ? (
            <Button
              type="button"
              variant="outline"
              disabled={disconnecting}
              onClick={() => void handleDisconnect()}
            >
              {disconnecting ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <Unplug className="mr-2 h-4 w-4" />
              )}
              Disconnect
            </Button>
          ) : (
            <span />
          )}
          <div className="flex gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={testing}
              onClick={() => void handleTest()}
            >
              {testing ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : null}
              Test
            </Button>
            <Button
              type="button"
              disabled={!canSave || saving}
              onClick={() => void handleSave()}
            >
              {saving ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : null}
              Save
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}