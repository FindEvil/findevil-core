"use client";

import { useEffect } from "react";
import { useParams, useRouter } from "next/navigation";

/** Legacy timeline route — redirects to the organization Incident Timeline. */
export default function OrganizationTimelineRedirectPage() {
  const params = useParams();
  const router = useRouter();
  const id = typeof params?.id === "string" ? params.id : "";

  useEffect(() => {
    if (id) {
      router.replace(`/organization/${id}/incident-timeline`);
    }
  }, [id, router]);

  return null;
}
