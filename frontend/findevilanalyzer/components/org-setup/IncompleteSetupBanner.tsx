"use client";

import { useState } from "react";
import Link from "next/link";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { X, Settings2 } from "lucide-react";

interface IncompleteSetupBannerProps {
  organizationId: number;
  falconConfigured?: boolean;
  storageConfigured?: boolean;
}

export function IncompleteSetupBanner({
  organizationId,
  falconConfigured,
  storageConfigured,
}: IncompleteSetupBannerProps) {
  const [dismissed, setDismissed] = useState(false);

  const needsIntegrations = !falconConfigured;
  const needsStorage = !storageConfigured;

  if (dismissed || (!needsIntegrations && !needsStorage)) {
    return null;
  }

  const parts: string[] = [];
  if (needsIntegrations) parts.push("security tools");
  if (needsStorage) parts.push("cloud storage");

  return (
    <Alert className="relative pr-12">
      <Settings2 className="size-4" />
      <AlertTitle>Finish setting up your organization</AlertTitle>
      <AlertDescription className="flex flex-wrap items-center gap-3">
        <span>
          Connect {parts.join(" and ")} to get the most from your workspace.
        </span>
        <Button asChild size="sm" variant="outline">
          <Link href={`/organization/${organizationId}/settings`}>
            Open settings
          </Link>
        </Button>
        <Button asChild size="sm" variant="link" className="h-auto p-0">
          <Link href={`/organizations/new?resume=${organizationId}`}>
            Resume setup
          </Link>
        </Button>
      </AlertDescription>
      <Button
        type="button"
        variant="ghost"
        size="icon"
        className="absolute right-2 top-2 size-8"
        onClick={() => setDismissed(true)}
        aria-label="Dismiss"
      >
        <X className="size-4" />
      </Button>
    </Alert>
  );
}
