'use client';

import { usePathname } from 'next/navigation';
import { useEffect } from 'react';

/**
 * Radix Dialog + react-remove-scroll can leave pointer-events / overflow on
 * body/html after client navigations if a portaled dialog unmounts mid-teardown.
 * Reset on every route change so the UI stays interactive.
 */
export function ModalBodyLockCleanup() {
  const pathname = usePathname();

  useEffect(() => {
    document.body.style.removeProperty('pointer-events');
    document.documentElement.style.removeProperty('pointer-events');
    document.body.style.removeProperty('overflow');
    document.documentElement.style.removeProperty('overflow');
    document.body.style.removeProperty('padding-right');
  }, [pathname]);

  return null;
}
