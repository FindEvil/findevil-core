"use client";

import { useState } from "react";
import { StorageStep } from "@/components/org-setup/StorageStep";
import { IntegrationSection } from "@/components/IntegrationProviderCard";
import type { StorageProviderId } from "@/lib/storage-catalog";

interface OrganizationStorageSettingsProps {
  organizationId: number;
}

export function OrganizationStorageSettings({
  organizationId,
}: OrganizationStorageSettingsProps) {
  const [selectedProvider, setSelectedProvider] =
    useState<StorageProviderId | null>(null);

  return (
    <IntegrationSection
      title="Cloud storage"
      description="Configure where forensic collections are stored. If not configured, platform storage is used."
      gridClassName="grid grid-cols-1 gap-4 sm:grid-cols-2"
    >
      <StorageStep
        organizationId={organizationId}
        selectedProvider={selectedProvider}
        onProviderChange={setSelectedProvider}
        onBack={() => undefined}
        onContinue={() => undefined}
        onSkip={() => undefined}
        embedded
        tilesOnly
      />
    </IntegrationSection>
  );
}
