"use client";

import type { ReactNode } from "react";
import { ChevronRight } from "lucide-react";
import { SheetClose } from "@/components/ui/sheet";
import { cn } from "@/lib/utils";
import { HOST_SIDEBAR_MIN_PX, clampHostSidebarWidth } from "@/lib/host-sidebar-width";

interface ResizableSheetBodyProps {
  width: number;
  dragging: boolean;
  onWidthChange: (next: number) => void;
  onDraggingChange: (dragging: boolean) => void;
  resizeLabel: string;
  closeLabel: string;
  children: ReactNode;
}

export function ResizableSheetBody({
  width,
  dragging,
  onWidthChange,
  onDraggingChange,
  resizeLabel,
  closeLabel,
  children,
}: ResizableSheetBodyProps) {
  const startDrag = (event: React.PointerEvent<HTMLButtonElement>) => {
    event.preventDefault();
    const startX = event.clientX;
    const startWidth = width;
    onDraggingChange(true);
    const target = event.currentTarget;
    target.setPointerCapture(event.pointerId);

    const onMove = (moveEvent: PointerEvent) => {
      const delta = startX - moveEvent.clientX;
      onWidthChange(clampHostSidebarWidth(startWidth + delta, window.innerWidth));
    };
    const onUp = () => {
      onDraggingChange(false);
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
      onWidthChange(clampHostSidebarWidth(width + step, window.innerWidth));
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      onWidthChange(clampHostSidebarWidth(width - step, window.innerWidth));
    } else if (event.key === "Home") {
      event.preventDefault();
      onWidthChange(HOST_SIDEBAR_MIN_PX);
    } else if (event.key === "End") {
      event.preventDefault();
      onWidthChange(clampHostSidebarWidth(window.innerWidth, window.innerWidth));
    }
  };

  return (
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
  );
}
