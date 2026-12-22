"use client";

import { Suspense } from "react";
import { OrganizationSetupWizard } from "@/components/org-setup/OrganizationSetupWizard";
import { Loader2 } from "lucide-react";

function WizardFallback() {
  return (
    <div className="flex min-h-screen items-center justify-center">
      <Loader2 className="size-8 animate-spin text-muted-foreground" />
    </div>
  );
}

export default function NewOrganizationPage() {
  return (
    <Suspense fallback={<WizardFallback />}>
      <OrganizationSetupWizard />
    </Suspense>
  );
}
