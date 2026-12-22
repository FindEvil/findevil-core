"use client";

import { useState } from "react";
import { Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { apiFetch } from "@/lib/api-client";
import type { AcquisitionJobResult } from "./types";

export function AcquisitionCancelButton({
  systemId,
  job,
  onCancelled,
  size = "sm",
  variant = "outline",
}: {
  systemId: number;
  job: AcquisitionJobResult;
  onCancelled?: () => void;
  size?: "sm" | "default";
  variant?: "outline" | "destructive";
}) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!job.can_cancel) {
    return null;
  }

  const handleCancel = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch(
        `/api/systems/${systemId}/acquisition-jobs/${job.id}/cancel/`,
        { method: "POST" }
      );
      if (!res.ok) {
        const data = (await res.json().catch(() => ({}))) as { error?: string };
        setError(data.error || "Could not cancel the collection.");
        return;
      }
      onCancelled?.();
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex flex-col items-start gap-1">
      <Button
        type="button"
        size={size}
        variant={variant}
        disabled={loading}
        onClick={() => void handleCancel()}
      >
        {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : "Cancel collection"}
      </Button>
      {error ? <p className="text-xs text-destructive">{error}</p> : null}
    </div>
  );
}