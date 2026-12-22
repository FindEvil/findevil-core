"use client";

import { Suspense } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Database, ShieldAlert } from "lucide-react";
import CaseDashboard from "@/components/CaseDashboard";
import { DetectionFindingsBrowser } from "@/components/DetectionFindingsBrowser";
import { AskAssistantButton } from "@/forensics-ai/components/investigation-assistant/AskAssistantButton";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";

export function DetectionsModule() {
  const { organization, orgId, refetch } = useOrganizationDetailContext();

  if (!organization) return null;

  return (
    <Card className="bg-card border-border">
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-foreground">
            <ShieldAlert className="h-5 w-5" />
            Detection findings
          </CardTitle>
          <div className="flex items-center gap-2">
            <AskAssistantButton selection={{ module: "detections" }} />
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <Tabs defaultValue="findings" className="w-full">
          <TabsList className="mb-4">
            <TabsTrigger value="findings">Findings</TabsTrigger>
            <TabsTrigger value="collections">Collections</TabsTrigger>
          </TabsList>
          <TabsContent value="findings" className="mt-0">
            <Suspense
              fallback={
                <p className="text-sm text-muted-foreground py-8 text-center">Loading findings…</p>
              }
            >
              <DetectionFindingsBrowser orgId={orgId} />
            </Suspense>
          </TabsContent>
          <TabsContent value="collections" className="mt-0">
            <div className="mb-3 flex items-center gap-2 text-sm text-muted-foreground">
              <Database className="h-4 w-4" />
              Optional groups for browsing rules (autorun uses the enabled Sigma catalog).
            </div>
            <CaseDashboard
              systems={organization.systems}
              caseId={orgId}
              onCaseUpdate={refetch}
            />
          </TabsContent>
        </Tabs>
      </CardContent>
    </Card>
  );
}
