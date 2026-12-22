import React from 'react';
import { FileText } from 'lucide-react';
import type { ArtifactSource, DetailFormatter } from './formatters/types';
import { usnjrnlFormatter } from './formatters/usnjrnl';
import { ualFormatter } from './formatters/ual';

// Registry to store formatters
class FormatterRegistry {
  private artifactFormatters: Map<string, DetailFormatter> = new Map();
  private defaultFormatter: DetailFormatter;

  constructor() {
    // Default formatter for unknown types
    this.defaultFormatter = {
      icon: React.createElement(FileText, { className: "h-4 w-4 text-gray-500" }),
      format: (source: ArtifactSource) => React.createElement("div", { className: "text-sm" },
        React.createElement("span", { className: "font-medium" }, "Unknown artifact type"),
        React.createElement("div", { className: "text-muted-foreground" }, source.system_name)
      ),
    };

    // Register formatters
    this.registerArtifact('useraccesslogging', ualFormatter);
    this.registerArtifact('usnjrnl', usnjrnlFormatter);
  }

  registerArtifact(type: string, formatter: DetailFormatter) {
    this.artifactFormatters.set(type, formatter);
  }

  getFormatter(artifactType: string) {
    return this.artifactFormatters.get(artifactType) || this.defaultFormatter;
  }
}

// Create and export the singleton instance
const formatters = new FormatterRegistry();
export { formatters }; 