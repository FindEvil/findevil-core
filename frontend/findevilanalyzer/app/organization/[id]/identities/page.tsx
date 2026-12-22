import { Suspense } from "react";
import { IdentityModule } from "@/components/org-modules/identity-module";

export default function IdentitiesPage() {
  return (
    <Suspense fallback={null}>
      <IdentityModule />
    </Suspense>
  );
}
