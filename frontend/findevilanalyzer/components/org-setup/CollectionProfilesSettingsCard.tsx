"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { CollectionProfileManager } from "@/components/acquire/CollectionProfileManager";

export function CollectionProfilesSettingsCard({
  organizationId,
}: {
  organizationId: number;
}) {
  const [open, setOpen] = useState(false);

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>EDR collection profiles</CardTitle>
          <CardDescription>
            Custom artifact bundles for the Acquire wizard alongside built-in triage profiles.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button type="button" variant="outline" onClick={() => setOpen(true)}>
            Manage collection profiles
          </Button>
        </CardContent>
      </Card>
      <CollectionProfileManager
        open={open}
        onOpenChange={setOpen}
        organizationId={organizationId}
      />
    </>
  );
}