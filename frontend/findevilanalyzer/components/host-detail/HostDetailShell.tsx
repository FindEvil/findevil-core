"use client";

import type { ReactNode } from "react";
import { ChevronRight, Loader2, Server } from "lucide-react";
import { SheetClose, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cn } from "@/lib/utils";
import { HOST_SIDEBAR_MIN_PX, clampHostSidebarWidth } from "@/lib/host-sidebar-width";

export type HostDetailTab = "overview" | "evidence" | "network" | "agent";

const TAB_ITEMS: { id: HostDetailTab; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "evidence", label: "Evidence" },
  { id: "network", label: "Network" },
  { id: "agent", label: "Agent" },
];

export interface HostDetailSummaryItem {
  label: string;
  value: ReactNode;
  title?: string;
}

interface HostDetailShellProps {
  title: string;
  typeLabel?: string | null;
  connectivity?: string | null;
  refreshing?: boolean;
  actions: ReactNode;
  summary: HostDetailSummaryItem[];
  overview: ReactNode;
  evidence: ReactNode;
  network: ReactNode;
  agent: ReactNode;
  activeTab?: HostDetailTab;
  onActiveTabChange?: (tab: HostDetailTab) => void;
  width: number;
  dragging: boolean;
  onWidthChange: (next: number) => void;
  onDraggingChange: (dragging: boolean) => void;
}

export function HostDetailShell({
  title,
  typeLabel,
  connectivity,
  refreshing,
  actions,
  summary,
  overview,
  evidence,
  network,
  agent,
  activeTab,
  onActiveTabChange,
  width,
  dragging,
  onWidthChange,
  onDraggingChange,
}: HostDetailShellProps) {
  const connectivityTone =
    connectivity === "Online"
      ? "text-emerald-500"
      : connectivity === "Offline" || connectivity === "Decommissioned"
        ? "text-amber-500"
        : "text-muted-foreground";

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
        dragging ? "border-l-violet-500" : "border-l-transparent hover:border-l-violet-500"
      )}
    >
      <button
        type="button"
        aria-label="Resize host panel"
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
          // Keep an opaque fill + icon in every interaction state (owner feedback on #653).
          "opacity-100 hover:bg-card hover:text-foreground hover:opacity-100",
          "active:bg-card active:text-foreground active:opacity-100",
          "focus:bg-card focus:text-foreground focus:opacity-100",
          "focus-visible:bg-card focus-visible:text-foreground focus-visible:opacity-100",
          "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500 focus-visible:ring-offset-2 focus-visible:ring-offset-background"
        )}
      >
        <ChevronRight className="h-4 w-4" aria-hidden />
        <span className="sr-only">Close host panel</span>
      </SheetClose>

      <SheetHeader className="space-y-2 border-b border-border px-4 pb-3 pt-4 text-left">
        <div className="flex flex-wrap items-center gap-2 pr-8">
          <span className="inline-flex h-7 w-7 items-center justify-center rounded-md bg-violet-500/15 text-violet-300">
            <Server className="h-4 w-4" aria-hidden />
          </span>
          <SheetTitle className="text-base font-semibold text-foreground">
            {title}
          </SheetTitle>
          {typeLabel ? (
            <span className="rounded-full border border-border bg-muted px-2 py-0.5 text-xs">
              {typeLabel}
            </span>
          ) : null}
          {connectivity ? (
            <span className={cn("text-xs font-medium", connectivityTone)}>
              ● {connectivity}
            </span>
          ) : null}
          {refreshing ? (
            <Loader2
              className="h-4 w-4 animate-spin text-muted-foreground"
              aria-label="Refreshing host details"
            />
          ) : null}
        </div>
        <div className="flex flex-wrap gap-2">{actions}</div>
        <div className="grid grid-cols-2 gap-x-4 gap-y-2 rounded-md border border-border bg-muted/30 px-3 py-2">
          {summary.map((item) => (
            <div key={item.label} className="min-w-0">
              <div className="text-[11px] text-muted-foreground">{item.label}</div>
              <div
                className="truncate text-xs text-foreground"
                title={item.title ?? (typeof item.value === "string" ? item.value : undefined)}
              >
                {item.value}
              </div>
            </div>
          ))}
        </div>
      </SheetHeader>

      <Tabs
        defaultValue={activeTab === undefined ? "overview" : undefined}
        value={activeTab}
        onValueChange={
          onActiveTabChange
            ? (v) => onActiveTabChange(v as HostDetailTab)
            : undefined
        }
        className="flex min-h-0 flex-1 flex-col"
      >
        <TabsList className="h-auto w-full justify-start gap-1 rounded-none border-b border-border bg-transparent px-3 py-0">
          {TAB_ITEMS.map((tab) => (
            <TabsTrigger
              key={tab.id}
              value={tab.id}
              className="rounded-none border-b-2 border-transparent px-2.5 py-2 text-xs data-[state=active]:border-violet-500 data-[state=active]:bg-transparent data-[state=active]:shadow-none"
            >
              {tab.label}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent
          value="overview"
          className="mt-0 min-h-0 flex-1 overflow-y-auto px-4 py-3"
        >
          {overview}
        </TabsContent>
        <TabsContent
          value="evidence"
          className="mt-0 min-h-0 flex-1 overflow-y-auto px-4 py-3"
        >
          {evidence}
        </TabsContent>
        <TabsContent
          value="network"
          className="mt-0 min-h-0 flex-1 overflow-y-auto px-4 py-3"
        >
          {network}
        </TabsContent>
        <TabsContent
          value="agent"
          className="mt-0 min-h-0 flex-1 overflow-y-auto px-4 py-3"
        >
          {agent}
        </TabsContent>
      </Tabs>
    </div>
  );
}
