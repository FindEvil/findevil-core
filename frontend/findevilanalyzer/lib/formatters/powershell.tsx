import React from 'react';
import { Terminal } from 'lucide-react';
import { DetailFormatter } from './types';

export const powershellFormatter: DetailFormatter = {
  icon: React.createElement(Terminal, { className: "h-3 w-3 text-teal-500" }),
  format: (source) => {
    return React.createElement("div", { className: "flex items-center gap-2" },
      React.createElement(Terminal, { className: "h-3 w-3 text-teal-500" }),
      React.createElement("div", { className: "flex-1 min-w-0" },
        React.createElement("div", { className: "text-gray-500" },
          `User ${(source.actor?.user?.name ?? source.user?.name) || 'Unknown'} executed PowerShell command '${source.process?.command_line || 'Unknown'}'`
        )
      )
    );
  }
}; 