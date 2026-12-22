"use client";

import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Loader2 } from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import { messageFromFailedApiResponse, parseApiResponseBody } from "@/lib/api-errors";

export interface M365BecIntegrationStatus {
  configured: boolean;
  cloud_region?: string;
  tenant_id?: string;
  connection_status?: string;
  source_gaps?: Record<string, unknown>;
  last_collection_at?: string;
  last_error?: string;
}

const CLOUD_OPTIONS = [
  { value: "commercial", label: "Microsoft 365 (Commercial)" },
  { value: "gcc", label: "GCC" },
  { value: "gcc_high", label: "GCC High" },
  { value: "dod", label: "DoD" },
  { value: "custom", label: "Custom (advanced)" },
];

export function Microsoft365BecIntegrationDialog({
  organizationId,
  open,
  onOpenChange,
  onSaved,
}: {
  organizationId: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved?: () => void;
}) {
  const { toast } = useToast();
  const [status, setStatus] = useState<M365BecIntegrationStatus | null>(null);
  const [cloudRegion, setCloudRegion] = useState("commercial");
  const [loading, setLoading] = useState(false);
  const [consentUrl, setConsentUrl] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await apiFetch(
      `/api/organizations/${organizationId}/integrations/microsoft365-bec/`
    );
    const text = await res.text();
    const parsed = parseApiResponseBody<M365BecIntegrationStatus>(text);
    if (!parsed.parseOk) {
      setStatus({ configured: false });
      return;
    }
    setStatus(parsed.data);
    if (parsed.data.cloud_region) setCloudRegion(parsed.data.cloud_region);
  }, [organizationId]);

  useEffect(() => {
    if (open) void load();
  }, [open, load]);

  const saveRegion = async () => {
    setLoading(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/integrations/microsoft365-bec/`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cloud_region: cloudRegion }),
        }
      );
      const text = await res.text();
      const parsed = parseApiResponseBody(text);
      if (!res.ok) {
        toast({
          title: "Save failed",
          description: messageFromFailedApiResponse(res.status, text, parsed, "Save failed"),
          variant: "destructive",
        });
        return;
      }
      await load();
      onSaved?.();
    } finally {
      setLoading(false);
    }
  };

  const startConsent = async () => {
    setLoading(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/integrations/microsoft365-bec/admin-consent/`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }
      );
      const text = await res.text();
      const parsed = parseApiResponseBody<{ admin_consent_url?: string; detail?: string }>(text);
      if (!res.ok || !parsed.parseOk || !parsed.data.admin_consent_url) {
        const detail =
          parsed.parseOk && parsed.data.detail
            ? parsed.data.detail
            : messageFromFailedApiResponse(res.status, text, parsed, "Consent link failed");
        toast({
          title: "Consent link failed",
          description: detail,
          variant: "destructive",
        });
        return;
      }
      setConsentUrl(parsed.data.admin_consent_url);
    } finally {
      setLoading(false);
    }
  };

  const runConnectionTest = async () => {
    setLoading(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/integrations/microsoft365-bec/connection-test/`,
        { method: "POST" }
      );
      const text = await res.text();
      const parsed = parseApiResponseBody(text);
      if (!res.ok) {
        toast({
          title: "Connection test failed",
          description: messageFromFailedApiResponse(
            res.status,
            text,
            parsed,
            "Connection test failed"
          ),
          variant: "destructive",
        });
        return;
      }
      await load();
      toast({ title: "Connection test finished" });
    } finally {
      setLoading(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>Microsoft 365</DialogTitle>
          <DialogDescription>
            Read-only audit, Entra, message trace, and mailbox settings. No mailbox content is
            collected.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-2">
            <Label>Cloud</Label>
            <Select value={cloudRegion} onValueChange={setCloudRegion}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CLOUD_OPTIONS.map((o) => (
                  <SelectItem key={o.value} value={o.value}>
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {status?.tenant_id ? (
            <p className="text-sm text-muted-foreground font-mono">Tenant: {status.tenant_id}</p>
          ) : null}
          {status?.connection_status ? (
            <p className="text-sm">Status: {status.connection_status}</p>
          ) : null}
          {consentUrl ? (
            <p className="text-sm break-all">
              <a href={consentUrl} target="_blank" rel="noopener noreferrer" className="underline">
                Open admin consent link
              </a>
            </p>
          ) : null}
        </div>
        <DialogFooter className="flex-wrap gap-2">
          <Button variant="outline" onClick={() => void saveRegion()} disabled={loading}>
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : "Save cloud"}
          </Button>
          <Button onClick={() => void startConsent()} disabled={loading}>
            Generate consent link
          </Button>
          <Button variant="secondary" onClick={() => void runConnectionTest()} disabled={loading}>
            Connection test
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}