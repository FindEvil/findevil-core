'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/components/ui/use-toast';
import {
  createDetectionGroup,
  deleteDetectionGroup,
  listDetectionGroups,
  toggleDetectionGroupAutorun,
  type DetectionGroupSummary,
} from '@/lib/detection-api';

interface System {
  id: number;
  name: string;
  os: string;
  ip_address: string;
  assigned_analyst: string;
  status: string;
  processing_progress: number;
}

interface CaseDashboardProps {
  systems: System[];
  caseId: string;
  onCaseUpdate: () => Promise<void>;
}

export default function CaseDashboard({ systems, caseId, onCaseUpdate }: CaseDashboardProps) {
  const { toast } = useToast();
  const [groups, setGroups] = useState<DetectionGroupSummary[]>([]);
  const [newGroupName, setNewGroupName] = useState('');
  const [newGroupDescription, setNewGroupDescription] = useState('');
  const [dialogOpen, setDialogOpen] = useState(false);
  const [creating, setCreating] = useState(false);

  const fetchGroups = useCallback(async () => {
    try {
      const data = await listDetectionGroups(caseId);
      setGroups(data.groups ?? []);
    } catch (error) {
      console.error('Error fetching detection groups:', error);
      toast({
        variant: 'destructive',
        title: 'Failed to load detection collections',
        description: error instanceof Error ? error.message : undefined,
      });
    }
  }, [caseId]);

  useEffect(() => {
    fetchGroups();
  }, [fetchGroups]);

  const handleCreateGroup = async (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!newGroupName.trim()) {
      toast({
        variant: 'destructive',
        title: 'Name required',
        description: 'Enter a name for the detection collection.',
      });
      return;
    }
    setCreating(true);
    const name = newGroupName.trim();
    try {
      await createDetectionGroup(caseId, {
        name,
        description: newGroupDescription.trim(),
      });
      setNewGroupName('');
      setNewGroupDescription('');
      setDialogOpen(false);
      await fetchGroups();
      await onCaseUpdate();
      toast({
        title: 'Detection collection created',
        description: `"${name}" is ready. Enable autorun when you add rules.`,
      });
    } catch (error) {
      console.error(error);
      toast({
        variant: 'destructive',
        title: 'Failed to create collection',
        description:
          error instanceof Error ? error.message : 'Check that you are signed in and migrations are applied.',
      });
    } finally {
      setCreating(false);
    }
  };

  const handleToggleAutorun = async (groupId: number) => {
    try {
      await toggleDetectionGroupAutorun(caseId, groupId);
      await fetchGroups();
      toast({ title: 'Autorun setting updated' });
    } catch (error) {
      console.error(error);
      toast({
        variant: 'destructive',
        title: 'Failed to update autorun',
        description: error instanceof Error ? error.message : undefined,
      });
    }
  };

  const handleRemoveGroup = async (groupId: number) => {
    try {
      await deleteDetectionGroup(caseId, groupId);
      await fetchGroups();
      await onCaseUpdate();
      toast({ title: 'Detection collection removed' });
    } catch (error) {
      console.error(error);
      toast({
        variant: 'destructive',
        title: 'Failed to remove collection',
        description: error instanceof Error ? error.message : undefined,
      });
    }
  };

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
      <Card className="bg-card border-border">
        <CardHeader>
          <CardTitle className="text-foreground">Case Overview</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <h3 className="text-lg font-semibold text-foreground">Systems</h3>
              <p className="text-3xl font-bold text-primary">{systems.length}</p>
            </div>
            <div>
              <h3 className="text-lg font-semibold text-foreground">Active Systems</h3>
              <p className="text-3xl font-bold text-primary">
                {systems.filter((s) => s.status === 'Active').length}
              </p>
            </div>
          </div>
        </CardContent>
      </Card>

      <Card className="bg-card border-border">
        <CardHeader className="flex flex-row items-center justify-between border-b border-border">
          <CardTitle className="text-foreground">Detection Collections</CardTitle>
          <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
            <DialogTrigger asChild>
              <Button variant="default">New Collection</Button>
            </DialogTrigger>
            <DialogContent className="bg-card border-border text-foreground">
              <DialogHeader>
                <DialogTitle className="text-foreground">Create Detection Collection</DialogTitle>
                <DialogDescription className="text-muted-foreground">
                  Org-scoped group of rules. Enable autorun to evaluate after EVTX ingest.
                </DialogDescription>
              </DialogHeader>
              <form className="grid gap-4 py-4" onSubmit={handleCreateGroup}>
                <div className="grid gap-2">
                  <Label htmlFor="group-name">Name</Label>
                  <Input
                    id="group-name"
                    value={newGroupName}
                    onChange={(e) => setNewGroupName(e.target.value)}
                    disabled={creating}
                    autoFocus
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="group-desc">Description</Label>
                  <Input
                    id="group-desc"
                    value={newGroupDescription}
                    onChange={(e) => setNewGroupDescription(e.target.value)}
                    disabled={creating}
                  />
                </div>
                <Button type="submit" disabled={creating}>
                  {creating ? 'Creating…' : 'Create'}
                </Button>
              </form>
            </DialogContent>
          </Dialog>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {groups.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                No detection collections yet. Sync rules with{' '}
                <code className="font-mono text-xs">sync_detection_pack</code> then create a collection here.
              </div>
            ) : (
              groups.map((group) => (
                <Card
                  key={group.id}
                  className="border-border transition-colors hover:bg-accent/50"
                >
                  <CardContent className="flex items-center justify-between p-4">
                    <div>
                      <h4 className="font-medium text-foreground">{group.name}</h4>
                      <p className="text-sm text-muted-foreground">{group.description}</p>
                      <div className="flex gap-2 mt-2">
                        <Badge variant="secondary">{group.detection_count} Rules</Badge>
                        <Badge variant={group.autorun_enabled ? 'default' : 'secondary'}>
                          {group.autorun_enabled ? 'Autorun on' : 'Autorun off'}
                        </Badge>
                      </div>
                    </div>
                    <div className="flex gap-2">
                      <Button variant="outline" onClick={() => handleToggleAutorun(group.id)}>
                        {group.autorun_enabled ? 'Disable autorun' : 'Enable autorun'}
                      </Button>
                      <Button variant="destructive" onClick={() => handleRemoveGroup(group.id)}>
                        Delete
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
