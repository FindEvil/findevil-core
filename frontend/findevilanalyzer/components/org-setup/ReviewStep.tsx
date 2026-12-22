"use client";

import { Button } from "@/components/ui/button";
import { Loader2 } from "lucide-react";
import { INTEGRATION_CATALOG } from "@/lib/integration-catalog";
import { STORAGE_CATALOG, type StorageProviderId } from "@/lib/storage-catalog";

interface ReviewStepProps {
  organizationName: string;
  connectedIntegrationIds: string[];
  storageProvider: StorageProviderId | null;
  integrationsSkipped: boolean;
  storageSkipped: boolean;
  onBack: () => void;
  onFinish: () => void;
  finishing?: boolean;
}

export function ReviewStep({
  organizationName,
  connectedIntegrationIds,
  storageProvider,
  integrationsSkipped,
  storageSkipped,
  onBack,
  onFinish,
  finishing,
}: ReviewStepProps) {
  const connectedEntries = connectedIntegrationIds
    .map((id) => INTEGRATION_CATALOG.find((e) => e.id === id))
    .filter((entry): entry is NonNullable<typeof entry> => Boolean(entry));

  const storageEntry = storageProvider
    ? STORAGE_CATALOG.find((e) => e.id === storageProvider)
    : null;
  const StorageIcon = storageEntry?.icon;

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <h2 className="text-2xl font-semibold tracking-tight">You&apos;re all set</h2>
        <p className="text-sm text-muted-foreground">
          Review your setup before opening the organization dashboard.
        </p>
      </div>

      <dl className="space-y-4 rounded-lg border p-4">
        <div>
          <dt className="text-sm font-medium text-muted-foreground">Organization</dt>
          <dd className="text-lg font-semibold">{organizationName}</dd>
        </div>

        <div>
          <dt className="text-sm font-medium text-muted-foreground">Security tools</dt>
          <dd className="mt-1">
            {connectedEntries.length > 0 ? (
              <ul className="space-y-1.5">
                {connectedEntries.map((entry) => {
                  const Icon = entry.icon;
                  return (
                    <li key={entry.id} className="flex items-center gap-2 text-sm">
                      <Icon className="size-4 shrink-0" />
                      <span>{entry.name}</span>
                    </li>
                  );
                })}
              </ul>
            ) : integrationsSkipped ? (
              <span className="text-sm text-muted-foreground">Skipped — configure later in Settings</span>
            ) : (
              <span className="text-sm text-muted-foreground">None connected</span>
            )}
          </dd>
        </div>

        <div>
          <dt className="text-sm font-medium text-muted-foreground">Storage</dt>
          <dd className="mt-1 text-sm">
            {storageEntry ? (
              <span className="flex items-center gap-2">
                {StorageIcon ? <StorageIcon className="size-4 shrink-0" /> : null}
                <span>{storageEntry.name}</span>
              </span>
            ) : storageSkipped ? (
              <span className="text-muted-foreground">Using platform storage (skipped)</span>
            ) : (
              <span className="text-muted-foreground">Using platform storage</span>
            )}
          </dd>
        </div>
      </dl>

      <div className="mt-2 flex items-center justify-between border-t border-border/60 pt-5">
        <Button type="button" variant="ghost" onClick={onBack}>
          Back
        </Button>
        <Button type="button" onClick={onFinish} disabled={finishing}>
          {finishing && <Loader2 className="mr-2 size-4 animate-spin" />}
          Finish setup
        </Button>
      </div>
    </div>
  );
}
