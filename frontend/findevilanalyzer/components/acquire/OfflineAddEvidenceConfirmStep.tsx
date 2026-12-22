"use client";

import { packageFilename, type OfflinePackage, type OfflineSystemDetails } from "./types";

interface OfflineAddEvidenceConfirmStepProps {
  host: OfflineSystemDetails;
  packages: OfflinePackage[];
}

export function OfflineAddEvidenceConfirmStep({
  host,
  packages,
}: OfflineAddEvidenceConfirmStepProps) {
  const readyPackages = packages.filter(
    (pkg) => pkg.phase === "ready" || pkg.phase === "confirmed"
  );
  const displayName = host.hostname || host.name;

  if (!readyPackages.length) {
    return (
      <p className="text-sm text-muted-foreground py-4">
        No packages are ready for confirmation yet.
      </p>
    );
  }

  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">
        Confirm adding offline evidence to this host. Parsing will run in the background after you
        continue.
      </p>
      <div className="rounded-lg border p-4 space-y-4">
        <div className="grid gap-3 sm:grid-cols-2 text-sm">
          <div>
            <span className="text-muted-foreground block mb-1">Host</span>
            <span className="font-medium">{displayName}</span>
          </div>
          {host.ip_address ? (
            <div>
              <span className="text-muted-foreground block mb-1">Primary IP</span>
              <span className="font-mono">{host.ip_address}</span>
            </div>
          ) : null}
          {host.os_display_name || host.os ? (
            <div className="sm:col-span-2">
              <span className="text-muted-foreground block mb-1">Operating system</span>
              <span>{host.os_display_name || host.os}</span>
            </div>
          ) : null}
        </div>
        <div>
          <span className="text-sm text-muted-foreground block mb-2">Collection package</span>
          <ul className="text-sm space-y-1">
            {readyPackages.map((pkg) => (
              <li
                key={pkg.id}
                className="font-medium truncate"
                title={packageFilename(pkg)}
              >
                {packageFilename(pkg)}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
