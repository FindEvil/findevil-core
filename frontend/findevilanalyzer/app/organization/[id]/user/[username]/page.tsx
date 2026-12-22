'use client';

import { useEffect, useMemo } from 'react';
import { useParams, useRouter } from 'next/navigation';

/** Legacy username profile → Identity list search redirect. */
export default function UserProfileRedirectPage() {
  const params = useParams();
  const router = useRouter();
  const id = typeof params?.id === 'string' ? params.id : '';
  const username = typeof params?.username === 'string' ? params.username : '';

  const q = useMemo(() => {
    if (!username) return '';
    try {
      return decodeURIComponent(username).replace(/\\\\/g, '\\');
    } catch {
      return username;
    }
  }, [username]);

  useEffect(() => {
    if (!id) return;
    const dest = q
      ? `/organization/${id}/identities?q=${encodeURIComponent(q)}`
      : `/organization/${id}/identities`;
    router.replace(dest);
  }, [id, q, router]);

  return null;
}
