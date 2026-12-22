import React from 'react';
import { Shield } from 'lucide-react';
import { DetailFormatter, getUnmappedFields, type ArtifactSource } from './types';

const KIND_LABEL: Record<string, string> = {
  path_tag: 'Path tag',
  asr_rule_state: 'ASR rule state',
  file_hashed: 'File hash',
  attack_score: 'Attack score',
  recent_threat: 'Recent threat',
  dropped_executable: 'Dropped executable',
  queue_entry: 'Queue entry',
  rollback_tracked: 'Rollback tracked',
  process_first_start: 'Process first start',
  lowfi_cloud_lookup: 'LowFi lookup',
  asr_block: 'ASR block',
  process_monitored: 'Process monitored',
  ransomware_detected: 'Ransomware detected',
  ransomware_remediated: 'Ransomware remediated',
};

export function mpEngineDbSummary(source: ArtifactSource): string {
  const unmapped = getUnmappedFields(source);
  const kind = String(unmapped.record_kind || '');
  const label = KIND_LABEL[kind] || 'MpEngineDb';
  if (kind === 'asr_rule_state') {
    const rule = String(unmapped.asr_rule_id || unmapped.context || '').trim();
    return rule ? `${label} ${rule}` : label;
  }
  if (kind === 'file_hashed') {
    const entry = String(unmapped.mft_entry || '').trim();
    const serial = String(unmapped.volume_serial || '').trim();
    const pivot = [serial, entry].filter(Boolean).join(' ');
    return pivot ? `${label} ${pivot}` : label;
  }
  const file = source.file as { name?: string; path?: string } | undefined;
  const name = String(file?.name || file?.path || unmapped.context || 'path');
  return `${label} ${name}`;
}

export const mpEngineDbFormatter: DetailFormatter = {
  icon: React.createElement(Shield, { className: 'h-4 w-4 text-rose-500' }),
  formatSummary: mpEngineDbSummary,
  format: (source) => {
    const summary = mpEngineDbSummary(source);
    const unmapped = getUnmappedFields(source);
    const sourceTable = String(unmapped.source_table || '');
    return React.createElement(
      'div',
      { className: 'flex flex-col gap-1' },
      React.createElement(
        'div',
        { className: 'flex items-center gap-2' },
        React.createElement(Shield, { className: 'h-4 w-4 text-rose-500' }),
        React.createElement('span', { className: 'font-medium break-all' }, summary)
      ),
      sourceTable
        ? React.createElement(
            'span',
            { className: 'text-xs text-muted-foreground font-mono' },
            sourceTable
          )
        : null
    );
  },
};
