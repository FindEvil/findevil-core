import React from 'react';
import { FileText, Folder } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { parseFirewallRuleDataFields } from '@/lib/artifact-filterable-fields';
import { DetailFormatter, ArtifactSource } from './types';

// Registry formatter types
interface RegistrySource extends ArtifactSource {
  type: 'key' | 'value';
  key_path: string;
  value_name?: string;
  is_deleted?: boolean;
  data?: string;
  fw_action?: string;
  fw_dir?: string;
  fw_name?: string;
  fw_app?: string;
}

// Registry formatter
export const registryFormatter: DetailFormatter<RegistrySource> = {
  icon: <FileText className="h-4 w-4 text-purple-500" />,
  format: (data: RegistrySource) => {
    const { type, key_path, value_name, is_deleted } = data;
    const isFw =
      /Services\\SharedAccess\\(?:Parameters|Defaults)\\FirewallPolicy\\FirewallRules$/i.test(
        String(key_path || '').replace(/\//g, '\\')
      );
    const parsed = isFw ? parseFirewallRuleDataFields(data) : {};
    const fwName = data.fw_name || parsed.name;
    const fwAction = data.fw_action || parsed.action;
    const fwDir = data.fw_dir || parsed.dir;
    return (
      <div className="flex flex-col gap-1">
        <div className="flex items-center gap-2 flex-wrap">
          {type === 'key' ? (
            <Folder className="w-4 h-4 min-w-4 min-h-4 text-blue-500" />
          ) : (
            <FileText className="w-4 h-4 min-w-4 min-h-4 text-purple-500" />
          )}
          {is_deleted && (
            <Badge variant="destructive" className="text-xs">
              Deleted
            </Badge>
          )}
          {isFw && fwName ? (
            <>
              <Badge variant="secondary" className="text-xs">
                {fwName}
              </Badge>
              {fwAction && (
                <Badge variant="outline" className="text-xs">
                  {fwAction}
                </Badge>
              )}
              {fwDir && (
                <Badge variant="outline" className="text-xs">
                  {fwDir}
                </Badge>
              )}
            </>
          ) : (
            <>
              <span className="text-muted-foreground text-sm">Value Name:</span>
              <Badge variant="secondary" className="text-xs font-mono">
                {value_name || '(Default)'}
              </Badge>
            </>
          )}
          <span className="text-muted-foreground text-sm ml-2">Key Path:</span>
          <span className="text-foreground font-mono text-xs break-all">
            {key_path}
          </span>
        </div>
      </div>
    );
  }
};

// Formatter Registry
export class FormatterRegistry {
  private artifactFormatters: Map<string, DetailFormatter> = new Map();
  private evtxFormatters: Map<number, DetailFormatter> = new Map();
  private defaultFormatter: DetailFormatter;

  constructor() {
    // Default formatter for unknown types
    this.defaultFormatter = {
      icon: React.createElement(FileText, { className: "h-4 w-4 text-muted-foreground" }),
      format: (source) => React.createElement("div", { className: "text-sm" },
        React.createElement("span", { className: "font-medium" }, "Unknown artifact type"),
        React.createElement("div", { className: "text-muted-foreground" }, source.system_name)
      ),
    };
  }

  // Register a formatter for an artifact type
  registerArtifact(type: string, formatter: DetailFormatter) {
    this.artifactFormatters.set(type, formatter);
  }

  // Register a formatter for a specific EVTX Event ID
  registerEvtxEvent(eventId: number, formatter: DetailFormatter) {
    this.evtxFormatters.set(eventId, formatter);
  }

  // Get formatter for an artifact
  getFormatter(artifactType: string, eventId?: number): DetailFormatter {
    if (artifactType === 'evtx' && eventId !== undefined) {
      return this.evtxFormatters.get(eventId) || this.artifactFormatters.get('evtx') || this.defaultFormatter;
    }
    return this.artifactFormatters.get(artifactType) || this.defaultFormatter;
  }
} 