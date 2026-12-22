"use client";

import { cn } from "@/lib/utils";
import { Check } from "lucide-react";

export const SETUP_STEPS = [
  { id: "name", label: "Name" },
  { id: "integrations", label: "Security tools" },
  { id: "storage", label: "Storage" },
  { id: "review", label: "Review" },
] as const;

export type SetupStepId = (typeof SETUP_STEPS)[number]["id"];

interface SetupStepIndicatorProps {
  currentStep: SetupStepId;
  className?: string;
}

export function SetupStepIndicator({ currentStep, className }: SetupStepIndicatorProps) {
  const currentIndex = SETUP_STEPS.findIndex((s) => s.id === currentStep);

  return (
    <nav aria-label="Setup progress" className={cn("w-full", className)}>
      <ol className="flex items-center justify-between gap-2">
        {SETUP_STEPS.map((step, index) => {
          const isComplete = index < currentIndex;
          const isCurrent = index === currentIndex;
          return (
            <li key={step.id} className="flex flex-1 flex-col items-center gap-2">
              <div className="flex w-full items-center">
                {index > 0 && (
                  <div
                    className={cn(
                      "h-0.5 flex-1",
                      isComplete ? "bg-primary" : "bg-muted"
                    )}
                  />
                )}
                <div
                  className={cn(
                    "flex size-8 shrink-0 items-center justify-center rounded-full border text-sm font-medium",
                    isComplete && "border-primary bg-primary text-primary-foreground",
                    isCurrent && "border-primary text-primary",
                    !isComplete && !isCurrent && "border-muted-foreground/30 text-muted-foreground"
                  )}
                >
                  {isComplete ? <Check className="size-4" /> : index + 1}
                </div>
                {index < SETUP_STEPS.length - 1 && (
                  <div
                    className={cn(
                      "h-0.5 flex-1",
                      index < currentIndex ? "bg-primary" : "bg-muted"
                    )}
                  />
                )}
              </div>
              <span
                className={cn(
                  "text-xs font-medium",
                  isCurrent ? "text-foreground" : "text-muted-foreground"
                )}
              >
                {step.label}
              </span>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
