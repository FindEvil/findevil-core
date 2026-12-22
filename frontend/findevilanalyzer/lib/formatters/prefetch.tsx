import React from 'react';
import { Clock } from 'lucide-react';
import { DetailFormatter, getUnmappedFields } from './types';

export const prefetchFormatter: DetailFormatter = {
  icon: React.createElement(Clock, { className: "h-4 w-4 text-yellow-500" }),
  format: (source) => {
    // OCSF: process.name, unmapped.prefetch_hash, unmapped.version (legacy fallback for old indices)
    const unmapped = getUnmappedFields(source);
    const executableName = source?.process?.name ?? source?.['Executable Name'];
    const prefetchHash = String(unmapped.prefetch_hash ?? source?.['Prefetch Hash'] ?? '');
    const version = String(unmapped.version ?? source?.['Version'] ?? '');

    return React.createElement("div", { className: "flex flex-col gap-2" },
      // Executable name
      React.createElement("div", { className: "flex items-center gap-2" },
        React.createElement(Clock, { className: "h-4 w-4 text-yellow-500" }),
        React.createElement("span", { className: "font-medium" },
          `Execution of "${executableName || 'Unknown Executable'}"`
        )
      ),
      
      // Version and Hash
      React.createElement("div", { className: "flex flex-wrap gap-2 text-xs" },
        version && React.createElement("span", { 
          className: "rounded-full border border-blue-500/30 bg-blue-500/15 px-2 py-0.5 text-blue-700 dark:text-blue-300"
        }, version),
        prefetchHash && React.createElement("span", { 
          className: "rounded-full border border-border bg-muted/60 px-2 py-0.5 font-mono text-foreground/85"
        }, `Hash: ${prefetchHash}`)
      )
    );
  }
}; 