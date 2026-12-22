"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

const ACTIVE_ORG_KEY = "findevil-active-organization";
const LEGACY_ACTIVE_CASE_KEY = "findevil-active-case";

export default function SearchRedirectPage() {
  const router = useRouter();

  useEffect(() => {
    const saved =
      localStorage.getItem(ACTIVE_ORG_KEY) ??
      localStorage.getItem(LEGACY_ACTIVE_CASE_KEY);
    if (saved) {
      try {
        const org = JSON.parse(saved) as { id: number };
        router.replace(`/organization/${org.id}/search`);
        return;
      } catch {
        // fall through
      }
    }
    router.replace("/organizations");
  }, [router]);

  return null;
}
