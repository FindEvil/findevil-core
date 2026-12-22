"use client";

import { useCallback, useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Card, CardContent } from "@/components/ui/card";
import { SetupStepIndicator, type SetupStepId } from "./SetupStepIndicator";
import { NameStep } from "./NameStep";
import { IntegrationsStep } from "./IntegrationsStep";
import { StorageStep } from "./StorageStep";
import { ReviewStep } from "./ReviewStep";
import { apiFetch } from "@/lib/api-client";
import {
  invalidateOrganizationDetailCache,
  invalidateOrganizationsCache,
} from "@/lib/shared-api-cache";
import type { StorageProviderId } from "@/lib/storage-catalog";

export function OrganizationSetupWizard() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const resumeId = searchParams?.get("resume");

  const [step, setStep] = useState<SetupStepId>("name");
  const [organizationId, setOrganizationId] = useState<number | null>(null);
  const [organizationName, setOrganizationName] = useState("");
  const [nameError, setNameError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [finishing, setFinishing] = useState(false);

  const [connectedIntegrationIds, setConnectedIntegrationIds] = useState<string[]>([]);
  const [integrationsSkipped, setIntegrationsSkipped] = useState(false);
  const [storageProvider, setStorageProvider] = useState<StorageProviderId | null>(null);
  const [storageSkipped, setStorageSkipped] = useState(false);

  useEffect(() => {
    if (!resumeId) return;
    const id = Number(resumeId);
    if (!Number.isFinite(id)) return;
    void (async () => {
      try {
        const res = await apiFetch(`/api/organizations/${id}/`);
        if (!res.ok) return;
        const data = await res.json();
        setOrganizationId(data.id);
        setOrganizationName(data.name);
        setStep("integrations");
      } catch {
        /* ignore */
      }
    })();
  }, [resumeId]);

  const handleCancel = () => {
    router.push("/");
  };

  const handleCreateOrganization = useCallback(async () => {
    const trimmed = organizationName.trim();
    if (!trimmed) return;

    setCreating(true);
    setNameError(null);
    try {
      const res = await apiFetch("/api/organizations/", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: trimmed, description: "" }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || err.name?.[0] || "Failed to create organization");
      }
      const data = await res.json();
      if (typeof data?.id !== "number") {
        throw new Error("Failed to create organization");
      }
      invalidateOrganizationsCache();
      setOrganizationId(data.id);
      setOrganizationName(data.name);
      setStep("integrations");
    } catch (e) {
      setNameError(e instanceof Error ? e.message : "Failed to create organization");
    } finally {
      setCreating(false);
    }
  }, [organizationName]);

  const patchSetup = useCallback(
    async (payload: Record<string, unknown>) => {
      if (!organizationId) return;
      await apiFetch(`/api/organizations/${organizationId}/setup/`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      invalidateOrganizationDetailCache(organizationId);
      invalidateOrganizationsCache();
    },
    [organizationId]
  );

  const handleFinish = async () => {
    if (!organizationId) return;
    setFinishing(true);
    try {
      await patchSetup({
        integrations_skipped: integrationsSkipped,
        storage_skipped: storageSkipped,
        storage_provider: storageProvider,
        connected_integrations: connectedIntegrationIds,
        complete: true,
      });
      router.push(`/organization/${organizationId}`);
    } catch {
      router.push(`/organization/${organizationId}`);
    } finally {
      setFinishing(false);
    }
  };

  return (
    <div className="mx-auto flex min-h-screen w-full max-w-4xl flex-col gap-8 px-6 py-10">
      <div className="space-y-2 text-center">
        <h1 className="text-3xl font-bold tracking-tight">New organization</h1>
        <p className="text-sm text-muted-foreground">
          Set up your workspace in a few quick steps.
        </p>
      </div>

      <SetupStepIndicator currentStep={step} className="mx-auto max-w-2xl" />

      <Card className="border-border/70 shadow-sm">
        <CardContent className="p-6 sm:p-8">
          {step === "name" && (
            <NameStep
              name={organizationName}
              onNameChange={setOrganizationName}
              onContinue={handleCreateOrganization}
              onCancel={handleCancel}
              loading={creating}
              error={nameError}
            />
          )}

          {step === "integrations" && organizationId !== null && (
            <IntegrationsStep
              organizationId={organizationId}
              connectedIds={connectedIntegrationIds}
              onConnectedChange={setConnectedIntegrationIds}
              onBack={() => setStep("name")}
              onContinue={() => {
                setIntegrationsSkipped(false);
                setStep("storage");
              }}
              onSkip={() => {
                setIntegrationsSkipped(true);
                setStep("storage");
              }}
            />
          )}

          {step === "storage" && organizationId !== null && (
            <StorageStep
              organizationId={organizationId}
              selectedProvider={storageProvider}
              onProviderChange={setStorageProvider}
              onBack={() => setStep("integrations")}
              onContinue={() => {
                setStorageSkipped(false);
                setStep("review");
              }}
              onSkip={() => {
                setStorageSkipped(true);
                setStorageProvider(null);
                setStep("review");
              }}
            />
          )}

          {step === "review" && organizationId !== null && (
            <ReviewStep
              organizationName={organizationName}
              connectedIntegrationIds={connectedIntegrationIds}
              storageProvider={storageProvider}
              integrationsSkipped={integrationsSkipped}
              storageSkipped={storageSkipped}
              onBack={() => setStep("storage")}
              onFinish={handleFinish}
              finishing={finishing}
            />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
