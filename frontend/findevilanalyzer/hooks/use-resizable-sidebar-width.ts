"use client";

import { useCallback, useEffect, useState } from "react";
import {
  HOST_SIDEBAR_DEFAULT_PX,
  clampHostSidebarWidth,
} from "@/lib/host-sidebar-width";

export function useResizableSidebarWidth(
  storageKey: string,
  defaultWidthPx = HOST_SIDEBAR_DEFAULT_PX
) {
  const [width, setWidthState] = useState(defaultWidthPx);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    const viewport = window.innerWidth;
    try {
      const raw = window.localStorage.getItem(storageKey);
      const parsed = raw ? Number(raw) : defaultWidthPx;
      setWidthState(clampHostSidebarWidth(parsed, viewport));
    } catch {
      setWidthState(clampHostSidebarWidth(defaultWidthPx, viewport));
    }
    const onResize = () => {
      setWidthState((current) => clampHostSidebarWidth(current, window.innerWidth));
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [storageKey, defaultWidthPx]);

  const setWidth = useCallback(
    (next: number) => {
      const clamped = clampHostSidebarWidth(next, window.innerWidth);
      try {
        window.localStorage.setItem(storageKey, String(clamped));
      } catch {
        // Ignore storage errors (private mode / quota).
      }
      setWidthState(clamped);
      return clamped;
    },
    [storageKey]
  );

  return { width, setWidth, dragging, setDragging };
}
