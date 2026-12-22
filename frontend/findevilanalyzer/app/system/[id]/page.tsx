'use client';

import { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { apiFetch } from '@/lib/api-client';
import { orgSearchHref } from '@/lib/org-search-href';
import { resolveSystemEsName } from '@/lib/system-detail';

/**
 * Legacy system timeline page — redirects to org Search with a host filter.
 */
export default function SystemViewRedirect() {
  const params = useParams();
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const id = params?.id;
    if (!id) return;

    let cancelled = false;
    (async () => {
      try {
        const response = await apiFetch(`/api/systems/${id}/`);
        if (!response.ok) {
          throw new Error(`Failed to load system (${response.status})`);
        }
        const data = (await response.json()) as {
          name?: string;
          hostname?: string;
          folder_path?: string;
          system_name_for_es?: string;
          organization_id?: number;
        };
        if (cancelled) return;
        const orgId = data.organization_id;
        if (orgId == null) {
          throw new Error('System has no organization');
        }
        const host = resolveSystemEsName(data);
        router.replace(orgSearchHref(orgId, host ? { host } : {}));
      } catch (e) {
        if (!cancelled) {
          setError(e instanceof Error ? e.message : 'Failed to redirect');
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [params?.id, router]);

  if (error) {
    return (
      <div className="flex min-h-[40vh] items-center justify-center p-6">
        <p className="text-sm text-destructive">{error}</p>
      </div>
    );
  }

  return (
    <div className="flex min-h-[40vh] items-center justify-center p-6">
      <p className="text-sm text-muted-foreground">Opening search…</p>
    </div>
  );
}
