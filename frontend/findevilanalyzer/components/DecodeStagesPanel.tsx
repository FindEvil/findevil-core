"use client";

import { useEffect, useState } from "react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  fetchDecodeStageArtifact,
  type DecodeStageArtifact,
} from "@/lib/decode-stages-api";

type DecodeStagesPanelProps = {
  organizationId: number | string;
  index: string;
  docId: string;
};

export function DecodeStagesPanel({
  organizationId,
  index,
  docId,
}: DecodeStagesPanelProps) {
  const [artifact, setArtifact] = useState<DecodeStageArtifact | null | undefined>(
    undefined
  );

  useEffect(() => {
    let cancelled = false;
    setArtifact(undefined);
    void (async () => {
      const data = await fetchDecodeStageArtifact(organizationId, index, docId);
      if (!cancelled) setArtifact(data);
    })();
    return () => {
      cancelled = true;
    };
  }, [organizationId, index, docId]);

  if (artifact === undefined) {
    return (
      <div className="mb-3 h-16 animate-pulse rounded-md border bg-muted/40" aria-hidden />
    );
  }
  if (!artifact || !artifact.stages?.length) {
    return null;
  }

  const defaultId =
    artifact.default_stage_id &&
    artifact.stages.some((s) => s.id === artifact.default_stage_id)
      ? artifact.default_stage_id
      : artifact.stages[artifact.stages.length - 1]?.id;

  return (
    <div className="mb-4 rounded-md border bg-muted/20">
      <Tabs defaultValue={defaultId} className="w-full">
        <TabsList className="h-8 justify-start rounded-none rounded-t-md border-b bg-transparent px-1">
          {artifact.stages.map((stage) => (
            <TabsTrigger
              key={stage.id}
              value={stage.id}
              className="h-7 px-2 text-xs data-[state=active]:bg-background"
            >
              {stage.label || stage.kind || stage.id}
            </TabsTrigger>
          ))}
        </TabsList>
        {artifact.stages.map((stage) => {
          const truncated =
            typeof stage.byte_length === "number" &&
            stage.preview != null &&
            stage.preview.length < stage.byte_length;
          return (
            <TabsContent key={stage.id} value={stage.id} className="m-0 p-0">
              <pre
                className="max-h-64 overflow-auto whitespace-pre-wrap break-all p-3 font-mono text-xs"
                aria-label={`Decoded stage: ${stage.label || stage.id}`}
              >
                {stage.preview}
              </pre>
              <div className="flex flex-wrap gap-2 border-t px-3 py-1.5 text-[10px] text-muted-foreground">
                <span>{stage.kind}</span>
                {stage.sha256 ? (
                  <span title={stage.sha256}>sha256:{stage.sha256.slice(0, 12)}…</span>
                ) : null}
                {typeof stage.byte_length === "number" ? (
                  <span>{stage.byte_length} bytes</span>
                ) : null}
                {truncated ? <span>preview truncated</span> : null}
              </div>
            </TabsContent>
          );
        })}
      </Tabs>
    </div>
  );
}
