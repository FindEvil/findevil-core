"use client";

import type { ReactNode } from "react";
import { useCallback, useEffect, useRef, useState } from "react";
import { ChevronRight } from "lucide-react";
import { Sheet, SheetClose, SheetContent } from "@/components/ui/sheet";
import { cn } from "@/lib/utils";
import {
  HOST_SIDEBAR_DEFAULT_PX,
  HOST_SIDEBAR_MIN_PX,
  clampHostSidebarWidth,
} from "@/lib/host-sidebar-width";

export const SHEET_SELECTABLE_ROW_ATTR = "data-sheet-selectable-row";
export const DEFAULT_KEEP_OPEN_SELECTOR = `[${SHEET_SELECTABLE_ROW_ATTR}]`;

/** Return true when an outside interaction targeted a selectable row that should swap content in place. */
export function shouldKeepDetailSheetOpen(
  target: EventTarget | null,
  selector: string | null
): boolean {
  if (!selector || !target) return false;
  const element =
    typeof (target as { closest?: unknown }).closest === "function"
      ? (target as Element)
      : (target as Node | null)?.parentElement ?? null;
  if (!element || typeof element.closest !== "function") return false;
  return element.closest(selector) !== null;
}

interface ResizableDetailSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** localStorage key used to persist this module's preferred panel width. */
  storageKey: string;
  /** Initial panel width in px when nothing is saved yet. */
  defaultWidth?: number;
  resizeLabel?: string;
  closeLabel?: string;
  /** Clicking elements matching this selector updates content instead of closing the drawer. */
  keepOpenSelector?: string | null;
  className?: string;
  children: ReactNode;
}

/**
 * Default right-hand detail sidebar template for Find Evil Forensics.
 *
 * Matches SystemInfoSidebar / HostDetailShell:
 * - Left-edge drag-to-resize handle (pointer + keyboard, persisted in localStorage)
 * - Circular opaque violet `>` caret close button centered on the left border at ~25% height
 * - Clicking another selectable row (`data-sheet-selectable-row`) keeps the sheet open so content swaps in 1 click
 */
export function ResizableDetailSheet({
  open,
  onOpenChange,
  storageKey,
  defaultWidth = HOST_SIDEBAR_DEFAULT_PX,
  resizeLabel = "Resize detail panel",
  closeLabel = "Close detail panel",
  keepOpenSelector = DEFAULT_KEEP_OPEN_SELECTOR,
  className,
  children,
}: ResizableDetailSheetProps) {
  const [width, setWidthState] = useState(defaultWidth);
  const [dragging, setDragging] = useState(false);
  // Capture whether the pointerdown target matched keepOpenSelector while still connected to the DOM.
  // Radix defers pointerDownOutside until after click/re-render, so unmemoized table cells may detach first.
  const keepOpenForPointerRef = useRef(false);

  useEffect(() => {
    if (!open || !keepOpenSelector) {
      keepOpenForPointerRef.current = false;
      return;
    }
    const onPointerDownCapture = (event: PointerEvent) => {
      keepOpenForPointerRef.current = shouldKeepDetailSheetOpen(
        event.target,
        keepOpenSelector
      );
    };
    document.addEventListener("pointerdown", onPointerDownCapture, true);
    return () => {
      document.removeEventListener("pointerdown", onPointerDownCapture, true);
    };
  }, [open, keepOpenSelector]);

  useEffect(() => {
    const viewport = window.innerWidth;
    try {
      const raw = window.localStorage.getItem(storageKey);
      const parsed = raw ? Number(raw) : defaultWidth;
      setWidthState(clampHostSidebarWidth(parsed, viewport));
    } catch {
      setWidthState(clampHostSidebarWidth(defaultWidth, viewport));
    }
    const onResize = () => {
      setWidthState((current) => clampHostSidebarWidth(current, window.innerWidth));
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [storageKey, defaultWidth]);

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

  const startDrag = (event: React.PointerEvent<HTMLButtonElement>) => {
    event.preventDefault();
    const startX = event.clientX;
    const startWidth = width;
    setDragging(true);
    const target = event.currentTarget;
    target.setPointerCapture(event.pointerId);

    const onMove = (moveEvent: PointerEvent) => {
      const delta = startX - moveEvent.clientX;
      setWidth(clampHostSidebarWidth(startWidth + delta, window.innerWidth));
    };
    const onUp = () => {
      setDragging(false);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  };

  const onHandleKeyDown = (event: React.KeyboardEvent<HTMLButtonElement>) => {
    const step = event.shiftKey ? 48 : 16;
    if (event.key === "ArrowLeft") {
      event.preventDefault();
      setWidth(clampHostSidebarWidth(width + step, window.innerWidth));
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      setWidth(clampHostSidebarWidth(width - step, window.innerWidth));
    } else if (event.key === "Home") {
      event.preventDefault();
      setWidth(HOST_SIDEBAR_MIN_PX);
    } else if (event.key === "End") {
      event.preventDefault();
      setWidth(clampHostSidebarWidth(window.innerWidth, window.innerWidth));
    }
  };

  const handleOutsideEvent = (event: {
    target: EventTarget | null;
    detail?: { originalEvent?: { target?: EventTarget | null } };
    preventDefault: () => void;
  }) => {
    const rawTarget = event.detail?.originalEvent?.target ?? event.target;
    if (
      keepOpenForPointerRef.current ||
      shouldKeepDetailSheetOpen(rawTarget, keepOpenSelector) ||
      shouldKeepDetailSheetOpen(event.target, keepOpenSelector)
    ) {
      event.preventDefault();
    }
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange} modal={false}>
      <SheetContent
        side="right"
        showOverlay={false}
        showCloseButton={false}
        style={{ width, maxWidth: "80vw" }}
        onPointerDownOutside={handleOutsideEvent}
        onInteractOutside={handleOutsideEvent}
        onFocusOutside={(event) => event.preventDefault()}
        className={cn(
          "w-full bg-card border-border text-foreground flex flex-col p-0 gap-0 sm:max-w-none",
          className
        )}
      >
        <div
          className={cn(
            "relative flex h-full min-h-0 flex-col border-l-2 transition-colors",
            dragging
              ? "border-l-violet-500"
              : "border-l-transparent hover:border-l-violet-500"
          )}
        >
          <button
            type="button"
            aria-label={resizeLabel}
            aria-orientation="vertical"
            aria-valuemin={HOST_SIDEBAR_MIN_PX}
            aria-valuenow={width}
            role="slider"
            className={cn(
              "absolute inset-y-0 left-0 z-20 w-2 -translate-x-1/2 cursor-col-resize touch-none",
              "bg-transparent hover:bg-violet-500/40 focus-visible:bg-violet-500/50 focus-visible:outline-none",
              dragging && "bg-violet-500/50"
            )}
            onPointerDown={startDrag}
            onKeyDown={onHandleKeyDown}
          />

          <SheetClose
            className={cn(
              "absolute left-0 top-[25%] z-30 flex h-7 w-7 -translate-x-1/2 items-center justify-center",
              "rounded-full border-2 border-violet-500 bg-card text-foreground shadow-sm",
              "opacity-100 hover:bg-card hover:text-foreground hover:opacity-100",
              "active:bg-card active:text-foreground active:opacity-100",
              "focus:bg-card focus:text-foreground focus:opacity-100",
              "focus-visible:bg-card focus-visible:text-foreground focus-visible:opacity-100",
              "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500 focus-visible:ring-offset-2 focus-visible:ring-offset-background"
            )}
          >
            <ChevronRight className="h-4 w-4" aria-hidden />
            <span className="sr-only">{closeLabel}</span>
          </SheetClose>

          {children}
        </div>
      </SheetContent>
    </Sheet>
  );
}
