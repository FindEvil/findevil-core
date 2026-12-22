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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Loader2 } from "lucide-react";
import { useToast } from "@/components/ui/use-toast";
import { apiFetch } from "@/lib/api-client";
import { messageFromFailedApiResponse, parseApiResponseBody } from "@/lib/api-errors";

export interface GoogleBecIntegrationStatus {
  configured: boolean;
  primary_domain?: string;
  impersonate_admin?: string;
  service_account_client_id?: string;
  connection_status?: string;
  source_gaps?: Record<string, unknown>;
  domain_wide_delegation_console_url?: string;
  scopes?: string[];
}

export function GoogleWorkspaceBecIntegrationDialog({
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
  const [primaryDomain, setPrimaryDomain] = useState("contoso.com");
  const [impersonateAdmin, setImpersonateAdmin] = useState("admin@contoso.com");
  const [status, setStatus] = useState<GoogleBecIntegrationStatus | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    const res = await apiFetch(
      `/api/organizations/${organizationId}/integrations/google-workspace-bec/`
    );
    const text = await res.text();
    const parsed = parseApiResponseBody<GoogleBecIntegrationStatus>(text);
    if (!parsed.parseOk) {
      setStatus({ configured: false });
      return;
    }
    setStatus(parsed.data);
    if (parsed.data.primary_domain) setPrimaryDomain(parsed.data.primary_domain);
    if (parsed.data.impersonate_admin) setImpersonateAdmin(parsed.data.impersonate_admin);
  }, [organizationId]);

  useEffect(() => {
    if (open) void load();
  }, [open, load]);

  const save = async () => {
    setLoading(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/integrations/google-workspace-bec/`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            primary_domain: primaryDomain.trim(),
            impersonate_admin: impersonateAdmin.trim(),
          }),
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
      toast({ title: "Google Workspace settings saved" });
    } finally {
      setLoading(false);
    }
  };

  const runConnectionTest = async () => {
    setLoading(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/integrations/google-workspace-bec/connection-test/`,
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

  const dwdUrl = status?.domain_wide_delegation_console_url;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>Google Workspace</DialogTitle>
          <DialogDescription>
            Domain-wide delegation for audit logs and Gmail settings. No message bodies or headers
            are collected.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          {status?.service_account_client_id ? (
            <p className="text-sm font-mono">
              Service account client ID: {status.service_account_client_id}
            </p>
          ) : null}
          {dwdUrl ? (
            <p className="text-sm">
              <a href={dwdUrl} target="_blank" rel="noopener noreferrer" className="underline">
                Domain-wide delegation console
              </a>
            </p>
          ) : null}
          <div className="space-y-2">
            <Label>Primary domain</Label>
            <Input value={primaryDomain} onChange={(e) => setPrimaryDomain(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label>Super admin email (impersonation)</Label>
            <Input value={impersonateAdmin} onChange={(e) => setImpersonateAdmin(e.target.value)} />
          </div>
          {status?.connection_status ? (
            <p className="text-sm">Status: {status.connection_status}</p>
          ) : null}
        </div>
        <DialogFooter className="flex-wrap gap-2">
          <Button onClick={() => void save()} disabled={loading}>
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : "Save"}
          </Button>
          <Button variant="secondary" onClick={() => void runConnectionTest()} disabled={loading}>
            Connection test
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}