"use client";

import { useEffect } from "react";
import { useParams, useRouter, useSearchParams } from "next/navigation";

/** Legacy route: redirect `/search-triage` → `/search` (preserve query). */
export default function SearchTriageRedirectPage() {
  const params = useParams();
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = params?.id as string | undefined;

  useEffect(() => {
    if (!id) return;
    const qs = searchParams?.toString();
    router.replace(`/organization/${id}/search${qs ? `?${qs}` : ""}`);
  }, [id, router, searchParams]);

  return null;
}
