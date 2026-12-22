'use client';

import { useEffect } from 'react';
import { useParams, useRouter } from 'next/navigation';

/** Legacy Users list → Identity list redirect. */
export default function UsersRedirectPage() {
  const params = useParams();
  const router = useRouter();
  const id = typeof params?.id === 'string' ? params.id : '';

  useEffect(() => {
    if (id) router.replace(`/organization/${id}/identities`);
  }, [id, router]);

  return null;
}
