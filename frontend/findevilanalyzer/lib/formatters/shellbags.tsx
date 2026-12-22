import React from 'react';
import { FolderOpen } from 'lucide-react';
import { DetailFormatter, getUnmappedFields } from './types';

export const shellbagsFormatter: DetailFormatter = {
  icon: React.createElement(FolderOpen, { className: "h-4 w-4 text-blue-500" }),
  format: (source) => {
    // Extract key information from OCSF format
    const file = source.file || {};
    const unmapped = getUnmappedFields(source);
    
    const fileName = file.name || 'Unknown';
    const filePath = file.path || '';
    const shellType = String(unmapped.shell_type || 'Unknown');
    const navigationPath = String(unmapped.navigation_path || '');
    const mftReference = String(unmapped.mft_reference || '');
    const hasBeenExplored = Boolean(unmapped.has_been_explored);
    const mruPosition = typeof unmapped.mru_position === 'number' ? unmapped.mru_position : -1;

    return React.createElement("div", { className: "flex flex-col gap-2" },
      // File/Folder name and type
      React.createElement("div", { className: "flex items-center gap-2" },
        React.createElement(FolderOpen, { className: "h-4 w-4 text-blue-500" }),
        React.createElement("span", { className: "font-medium" },
          `${shellType}: "${fileName}"`
        )
      ),
      
      // File path
      filePath && React.createElement("div", { className: "text-sm text-gray-600 font-mono" },
        filePath
      ),
      
      // Navigation path (if different from file path)
      navigationPath && navigationPath !== filePath && React.createElement("div", { className: "text-xs text-gray-500" },
        `Navigation: ${navigationPath}`
      ),
      
      // Additional metadata
      React.createElement("div", { className: "flex gap-2 text-xs text-gray-600" },
        // Shell type badge
        React.createElement("span", { 
          className: "bg-blue-100 text-blue-800 px-2 py-0.5 rounded-full"
        }, shellType),
        
        // MFT reference if available
        mftReference && mftReference !== '0-0' && React.createElement("span", { 
          className: "bg-green-100 text-green-800 px-2 py-0.5 rounded-full"
        }, `MFT: ${mftReference}`),
        
        // Explored status
        hasBeenExplored && React.createElement("span", { 
          className: "bg-orange-100 text-orange-800 px-2 py-0.5 rounded-full"
        }, "Explored"),
        
        // MRU position if available
        mruPosition >= 0 && React.createElement("span", { 
          className: "bg-purple-100 text-purple-800 px-2 py-0.5 rounded-full"
        }, `MRU: ${mruPosition}`)
      )
    );
  }
};
