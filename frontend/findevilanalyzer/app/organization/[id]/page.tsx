"use client";

import { useEffect } from "react";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { VALID_TAB_REDIRECTS } from "@/config/org-modules";

export default function OrganizationIndexRedirect() {
  const params = useParams();
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = params?.id as string | undefined;
  const tab = searchParams?.get("tab");
  const target = VALID_TAB_REDIRECTS[tab ?? ""] ?? "overview";

  useEffect(() => {
    if (id) {
      router.replace(`/organization/${id}/${target}`);
    }
  }, [id, target, router]);

  return null;
}
