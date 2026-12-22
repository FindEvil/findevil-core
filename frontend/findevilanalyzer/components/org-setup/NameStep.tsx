"use client";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

interface NameStepProps {
  name: string;
  onNameChange: (name: string) => void;
  onContinue: () => void;
  onCancel: () => void;
  loading?: boolean;
  error?: string | null;
}

export function NameStep({
  name,
  onNameChange,
  onContinue,
  onCancel,
  loading,
  error,
}: NameStepProps) {
  const trimmed = name.trim();
  const canContinue = trimmed.length > 0 && !loading;

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <h2 className="text-2xl font-semibold tracking-tight">Name your organization</h2>
        <p className="text-sm text-muted-foreground">
          This is how your workspace will appear across cases and systems.
        </p>
      </div>

      <div className="space-y-2">
        <Label htmlFor="org-name">Organization name</Label>
        <Input
          id="org-name"
          value={name}
          onChange={(e) => onNameChange(e.target.value)}
          placeholder="Acme Security"
          autoFocus
          onKeyDown={(e) => {
            if (e.key === "Enter" && canContinue) onContinue();
          }}
        />
        {error && <p className="text-sm text-destructive">{error}</p>}
      </div>

      <div className="mt-2 flex items-center justify-between border-t border-border/60 pt-5">
        <Button type="button" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="button" onClick={onContinue} disabled={!canContinue}>
          {loading ? "Creating…" : "Continue"}
        </Button>
      </div>
    </div>
  );
}
