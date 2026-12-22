"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ChevronDown, Loader2, RefreshCw } from "lucide-react";
import { loadActiveAcquisitionJobs } from "./active-acquisition-jobs";
import { jobStatusLabel, artifactProgressPercent, type AcquisitionJobResult } from "./types";

interface ActiveAcquisitionJobsPanelProps {
  organizationId: number;
  onJobsChange?: (activeSystemIds: number[]) => void;
}

export function ActiveAcquisitionJobsPanel({
  organizationId,
  onJobsChange,
}: ActiveAcquisitionJobsPanelProps) {
  const [jobs, setJobs] = useState<AcquisitionJobResult[]>([]);
  const [loading, setLoading] = useState(true);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const fetchActiveJobs = useCallback(async () => {
    try {
      const list = await loadActiveAcquisitionJobs(organizationId);
      if (!list) return;
      setJobs(list);
      onJobsChange?.(list.map((job) => job.system_id));
    } finally {
      setLoading(false);
    }
  }, [organizationId, onJobsChange]);

  useEffect(() => {
    void fetchActiveJobs();
    pollRef.current = setInterval(() => void fetchActiveJobs(), 6000);
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [fetchActiveJobs]);

  if (loading) {
    return null;
  }

  if (!jobs.length) {
    return null;
  }

  return (
    <Card className="border-primary/30 bg-primary/5">
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
        <CardTitle className="text-base font-semibold flex items-center gap-2">
          <Loader2 className="h-4 w-4 animate-spin text-primary" />
          Active acquisitions ({jobs.length})
        </CardTitle>
        <Button variant="ghost" size="sm" onClick={() => void fetchActiveJobs()}>
          <RefreshCw className="h-4 w-4" />
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        {jobs.map((job) => {
          const percent = artifactProgressPercent(job);
          const isExpanded = expandedId === job.id;
          return (
            <Collapsible
              key={job.id}
              open={isExpanded}
              onOpenChange={(open) => setExpandedId(open ? job.id : null)}
            >
              <div className="rounded-lg border bg-card">
                <CollapsibleTrigger asChild>
                  <button
                    type="button"
                    className="flex w-full flex-col gap-2 p-3 text-left hover:bg-muted/40 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium truncate">
                          {job.system_hostname || job.system_name || `System ${job.system_id}`}
                        </span>
                        <Badge variant="outline">{jobStatusLabel(job.status)}</Badge>
                        {job.profile_id && (
                          <span className="text-xs text-muted-foreground">{job.profile_id}</span>
                        )}
                      </div>
                      <p className="text-xs text-muted-foreground mt-1 truncate">
                        {job.error ||
                          job.message ||
                          "Collecting artifacts in the background…"}
                      </p>
                    </div>
                    <div className="flex items-center gap-3 sm:w-48">
                      <Progress value={percent} className="h-2 flex-1" />
                      <span className="text-xs text-muted-foreground w-10 text-right">{percent}%</span>
                      <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" />
                    </div>
                  </button>
                </CollapsibleTrigger>
                <CollapsibleContent>
                  <div className="border-t px-3 pb-3">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Artifact</TableHead>
                          <TableHead>Status</TableHead>
                          <TableHead>Details</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {(job.artifacts || []).map((artifact) => (
                          <TableRow key={artifact.id}>
                            <TableCell className="text-sm">{artifact.label}</TableCell>
                            <TableCell>
                              <Badge
                                variant={
                                  artifact.status === "success"
                                    ? "default"
                                    : artifact.status === "running"
                                      ? "secondary"
                                      : artifact.status === "pending"
                                        ? "outline"
                                        : "destructive"
                                }
                                className="text-xs capitalize"
                              >
                                {artifact.status === "running" && (
                                  <Loader2 className="mr-1 h-3 w-3 animate-spin inline" />
                                )}
                                {artifact.status}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-xs text-muted-foreground max-w-[240px] truncate">
                              {artifact.error || artifact.local_filename || "—"}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                </CollapsibleContent>
              </div>
            </Collapsible>
          );
        })}
      </CardContent>
    </Card>
  );
}
