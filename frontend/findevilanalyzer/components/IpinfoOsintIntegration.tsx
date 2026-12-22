"use client";

import { useRef, useState } from "react";
import { Globe } from "lucide-react";
import {
  OsintProviderCard,
  type OsintIntegrationStatus,
} from "@/components/OsintProviderIntegration";
import { Button } from "@/components/ui/button";
import { Loader2 } from "lucide-react";
import { apiFetch } from "@/lib/api-client";
import { useToast } from "@/components/ui/use-toast";
import {
  messageFromFailedApiResponse,
  parseApiResponseBody,
} from "@/lib/api-errors";

export interface IpinfoMmdbStatus {
  available?: boolean;
  dataset_date?: string | null;
  sha256_hex?: string;
  source?: string;
  attribution?: {
    text?: string;
    url?: string;
    license?: string;
  };
}

export type IpinfoIntegrationStatus = OsintIntegrationStatus & {
  mmdb?: IpinfoMmdbStatus;
  attribution?: { text?: string; url?: string; license?: string };
  rest_api_configured?: boolean;
};

const IPINFO_FIELDS = [
  {
    key: "api_key",
    label: "IPinfo API token (optional)",
    type: "password" as const,
    placeholder: "Layers paid REST fields on top of local Lite MMDB",
    required: false,
  },
];

function IpinfoExtras({
  organizationId,
  status,
  onChanged,
}: {
  organizationId: string;
  status: IpinfoIntegrationStatus | null;
  onChanged: () => Promise<void>;
}) {
  const { toast } = useToast();
  const fileRef = useRef<HTMLInputElement>(null);
  const [uploading, setUploading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const mmdb = status?.mmdb;
  const attribution = status?.attribution ?? mmdb?.attribution;

  const upload = async (file: File) => {
    setUploading(true);
    try {
      const body = new FormData();
      body.append("file", file);
      const res = await apiFetch(
        `/api/organizations/${organizationId}/integrations/osint/ipinfo/mmdb/upload/`,
        { method: "POST", body }
      );
      const text = await res.text();
      const parsed = parseApiResponseBody(text);
      if (!res.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Upload failed")
        );
      }
      toast({ title: "Lite MMDB uploaded" });
      await onChanged();
    } catch (e) {
      toast({
        title: "Upload failed",
        description: e instanceof Error ? e.message : "Could not upload MMDB",
        variant: "destructive",
      });
    } finally {
      setUploading(false);
    }
  };

  const refreshMirror = async () => {
    setRefreshing(true);
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/integrations/osint/ipinfo/mmdb/refresh/`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mode: "mirror" }) }
      );
      const text = await res.text();
      const parsed = parseApiResponseBody(text);
      if (!res.ok) {
        throw new Error(
          messageFromFailedApiResponse(res.status, text, parsed, "Refresh failed")
        );
      }
      toast({ title: "Lite MMDB refresh started" });
      await onChanged();
    } catch (e) {
      toast({
        title: "Refresh failed",
        description: e instanceof Error ? e.message : "Could not refresh MMDB",
        variant: "destructive",
      });
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="flex flex-col gap-4 border-t border-border pt-4">
      <div className="space-y-1">
        <p className="text-sm font-medium">Local Lite MMDB</p>
        <p className="text-xs text-muted-foreground">
          Zero-egress ASN/geo baseline (country, ASN, AS name/domain). Works without an API token.
        </p>
        <ul className="mt-2 text-xs text-muted-foreground">
          <li>
            Status:{" "}
            <span className="font-mono text-foreground">
              {mmdb?.available ? "available" : "not installed"}
            </span>
          </li>
          {mmdb?.dataset_date ? (
            <li>
              Dataset date: <span className="font-mono text-foreground">{mmdb.dataset_date}</span>
            </li>
          ) : null}
          {mmdb?.sha256_hex ? (
            <li className="truncate">
              SHA-256: <span className="font-mono text-foreground">{mmdb.sha256_hex}</span>
            </li>
          ) : null}
        </ul>
      </div>

      {attribution?.text ? (
        <p className="text-xs text-muted-foreground">
          {attribution.text}{" "}
          <a
            href={attribution.url ?? "https://ipinfo.io"}
            target="_blank"
            rel="noreferrer"
            className="underline"
          >
            ipinfo.io
          </a>
          {attribution.license ? ` · ${attribution.license}` : null}
        </p>
      ) : null}

      <div className="flex flex-wrap gap-2">
        <input
          ref={fileRef}
          type="file"
          accept=".mmdb"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void upload(f);
            e.target.value = "";
          }}
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={uploading}
          onClick={() => fileRef.current?.click()}
        >
          {uploading ? <Loader2 className="size-4 animate-spin" /> : "Upload .mmdb"}
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={refreshing}
          onClick={() => void refreshMirror()}
        >
          {refreshing ? <Loader2 className="size-4 animate-spin" /> : "Refresh from mirror"}
        </Button>
      </div>
    </div>
  );
}

export function IpinfoOsintCard({
  organizationId,
  onIntegrationChange,
}: {
  organizationId: string;
  onIntegrationChange?: () => void | Promise<void>;
}) {
  return (
    <OsintProviderCard
      organizationId={organizationId}
      providerId="ipinfo"
      name="IPinfo"
      description="Local Lite MMDB ASN/geo baseline with optional REST API layering (VPN/proxy/hosting)"
      icon={Globe}
      fields={IPINFO_FIELDS}
      onIntegrationChange={onIntegrationChange}
      renderExtras={({ status, refresh }) => (
        <IpinfoExtras
          organizationId={organizationId}
          status={status as IpinfoIntegrationStatus | null}
          onChanged={refresh}
        />
      )}
    />
  );
}