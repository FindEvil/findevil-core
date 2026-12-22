import React from 'react';
import { Case } from '../types/Case';
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

interface CaseTileProps {
  caseItem: Case;
}

const CaseTile: React.FC<CaseTileProps> = ({ caseItem }) => {
  return (
    <Card className="h-full">
      <CardHeader>
        <CardTitle>{caseItem.name}</CardTitle>
      </CardHeader>
      <CardContent>
        <p className="text-sm text-muted-foreground mb-4">{caseItem.description}</p>
        <div className="text-sm">
          <p>Systems: {caseItem.systems.length}</p>
          <p>Created: {new Date(caseItem.created_at).toLocaleDateString()}</p>
          <p>Last Updated: {new Date(caseItem.last_updated).toLocaleDateString()}</p>
        </div>
      </CardContent>
    </Card>
  );
};

export default CaseTile;
