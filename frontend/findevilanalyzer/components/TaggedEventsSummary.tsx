import React from 'react';
import { Tag, AlertTriangle, AlertCircle, CheckCircle, Download, ExternalLink } from 'lucide-react';
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";

export const TaggedEventsSummary: React.FC = () => {
  // Mock tagged events data
  const mockTaggedEvents = [
    {
      id: '1',
      timestamp: '2024-10-24 14:30:00',
      system: 'WORKSTATION-01',
      artifact: 'Security Event Log',
      description: 'Suspicious PowerShell execution detected',
      tag: 'malicious',
      analyst: 'analyst1'
    },
    {
      id: '2',
      timestamp: '2024-10-24 13:15:00',
      system: 'SERVER-01',
      artifact: 'Prefetch',
      description: 'Unknown executable found in prefetch',
      tag: 'suspicious',
      analyst: 'analyst2'
    },
    {
      id: '3',
      timestamp: '2024-10-24 12:00:00',
      system: 'WORKSTATION-02',
      artifact: 'MFT',
      description: 'File creation in temp directory',
      tag: 'suspicious',
      analyst: 'analyst1'
    }
  ];

  const maliciousCount = mockTaggedEvents.filter(e => e.tag === 'malicious').length;
  const suspiciousCount = mockTaggedEvents.filter(e => e.tag === 'suspicious').length;
  const totalCount = mockTaggedEvents.length;

  const getTagColor = (tag: string) => {
    switch (tag) {
      case 'malicious':
        return 'bg-red-500/10 text-red-500 border-red-500/20';
      case 'suspicious':
        return 'bg-orange-500/10 text-orange-500 border-orange-500/20';
      case 'benign':
        return 'bg-green-500/10 text-green-500 border-green-500/20';
      default:
        return 'bg-blue-500/10 text-blue-500 border-blue-500/20';
    }
  };

  const getTagIcon = (tag: string) => {
    switch (tag) {
      case 'malicious':
        return <AlertTriangle className="h-4 w-4" />;
      case 'suspicious':
        return <AlertCircle className="h-4 w-4" />;
      case 'benign':
        return <CheckCircle className="h-4 w-4" />;
      default:
        return <Tag className="h-4 w-4" />;
    }
  };

  return (
    <div className="space-y-6">
      {/* Statistics Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card className="bg-card border-border">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-2">
              <Tag className="h-5 w-5 text-primary" />
              <span className="text-sm text-muted-foreground">Total Tagged</span>
            </div>
            <div className="text-2xl font-bold text-foreground">{totalCount}</div>
            <div className="text-xs text-muted-foreground mt-1">Events marked by analysts</div>
          </CardContent>
        </Card>

        <Card className="bg-card border-border">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-2">
              <AlertTriangle className="h-5 w-5 text-destructive" />
              <span className="text-sm text-muted-foreground">Malicious</span>
            </div>
            <div className="text-2xl font-bold text-destructive">{maliciousCount}</div>
            <div className="text-xs text-muted-foreground mt-1">Confirmed threats</div>
          </CardContent>
        </Card>

        <Card className="bg-card border-border">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-2">
              <AlertCircle className="h-5 w-5 text-orange-500" />
              <span className="text-sm text-muted-foreground">Suspicious</span>
            </div>
            <div className="text-2xl font-bold text-orange-500">{suspiciousCount}</div>
            <div className="text-xs text-muted-foreground mt-1">Requires investigation</div>
          </CardContent>
        </Card>

        <Card className="bg-card border-border flex items-center justify-center">
          <CardContent className="p-4 w-full">
            <Button
              variant="default"
              size="sm"
              className="w-full"
              disabled
            >
              <Download className="h-4 w-4 mr-2" />
              Export Report
            </Button>
          </CardContent>
        </Card>
      </div>

      {/* Recent Tagged Events */}
      <div>
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-medium text-muted-foreground">Recent Tagged Events</h3>
          <Button
            variant="ghost"
            size="sm"
            className="text-primary hover:text-primary/90"
            disabled
          >
            View All
            <ExternalLink className="h-4 w-4 ml-2" />
          </Button>
        </div>

        <div className="space-y-3">
          {mockTaggedEvents.map((event) => (
            <Card
              key={event.id}
              className="bg-card border-border transition-colors hover:bg-accent/50"
            >
              <CardContent className="p-4">
                <div className="flex items-start justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <Badge variant="outline" className={getTagColor(event.tag)}>
                      <span className="flex items-center gap-1">
                        {getTagIcon(event.tag)}
                        {event.tag}
                      </span>
                    </Badge>
                    <Badge variant="secondary">
                      {event.system}
                    </Badge>
                  </div>
                  <span className="text-xs text-muted-foreground">{event.timestamp}</span>
                </div>
                <p className="text-sm text-foreground mb-2">{event.description}</p>
                <div className="flex items-center justify-between text-xs">
                  <span className="text-muted-foreground">
                    <span className="text-muted-foreground">Source:</span> {event.artifact}
                  </span>
                  <span className="text-muted-foreground">
                    <span className="text-muted-foreground">Tagged by:</span> {event.analyst}
                  </span>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      </div>

      <div className="text-center text-sm text-muted-foreground italic py-4">
        Note: This is placeholder data. Event tagging functionality coming soon.
      </div>
    </div>
  );
};

