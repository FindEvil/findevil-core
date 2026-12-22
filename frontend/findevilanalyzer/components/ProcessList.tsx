import React from 'react';

interface ProcessListProps {
  systemId: number;
  systemName: string;
}

const ProcessList: React.FC<ProcessListProps> = () => {
  return (
    <div className="p-4">
      <h2 className="text-xl font-semibold mb-4">Process List</h2>
      <p className="text-muted-foreground">Process listing functionality coming soon...</p>
    </div>
  );
};

export default ProcessList; 