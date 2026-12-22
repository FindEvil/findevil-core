"use client";

import { useCallback, useEffect, useState } from "react";
import {
  HOST_SIDEBAR_DEFAULT_PX,
  clampHostSidebarWidth,
  readStoredHostSidebarWidth,
  writeStoredHostSidebarWidth,
} from "@/lib/host-sidebar-width";

export function useHostSidebarWidth() {
  const [width, setWidthState] = useState(HOST_SIDEBAR_DEFAULT_PX);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    const viewport = window.innerWidth;
    setWidthState(readStoredHostSidebarWidth(window.localStorage, viewport));
    const onResize = () => {
      setWidthState((current) => clampHostSidebarWidth(current, window.innerWidth));
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const setWidth = useCallback((next: number) => {
    const clamped = writeStoredHostSidebarWidth(
      window.localStorage,
      next,
      window.innerWidth
    );
    setWidthState(clamped);
    return clamped;
  }, []);

  return { width, setWidth, dragging, setDragging };
}
