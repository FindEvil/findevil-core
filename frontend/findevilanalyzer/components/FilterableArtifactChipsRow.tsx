'use client';

import * as React from 'react';
import { DetailFieldFilterChip } from '@/components/DetailFieldFilterChip';
import {
  ARTIFACT_FILTERABLE_FIELDS,
  type ArtifactSource,
} from '@/lib/artifact-filterable-fields';
import type { HostnameFilterOp } from '@/lib/field-filters';

export interface FilterableArtifactChipsRowProps {
  /** Elasticsearch index name (e.g. `registry`, `usnjrnl`). */
  index: string;
  source: ArtifactSource;
  showFilter: boolean;
  onAddFilter: (field: string, op: HostnameFilterOp, value: string) => void;
  leading?: React.ReactNode;
}

/**
 * Renders declarative filter chips + monospace values for the search table details column.
 */
export function FilterableArtifactChipsRow({
  index,
  source,
  showFilter,
  onAddFilter,
  leading,
}: FilterableArtifactChipsRowProps) {
  const defs = ARTIFACT_FILTERABLE_FIELDS[index];
  if (!defs?.length) return null;

  return (
    <div className="flex flex-wrap items-center gap-2">
      {leading}
      {defs.map((def) => {
        if (def.when && !def.when(source)) return null;
        const fv = def.filterValue(source);
        const showBeside = def.showDisplayBeside !== false;
        const dv = def.displayValue?.(source) ?? fv;
        return (
          <React.Fragment key={def.id}>
            <DetailFieldFilterChip
              showFilter={showFilter}
              esField={def.esField}
              filterValue={fv}
              onAddFilter={onAddFilter}
              pillClassName={def.pillClassName}
              ariaLabel={def.ariaLabel(source)}
            >
              {def.chipLabelText?.(source) ?? def.chipLabel}
            </DetailFieldFilterChip>
            {showBeside && dv !== '' ? (
              <span className="font-mono text-xs break-all text-foreground min-w-0 max-w-full">
                {dv}
              </span>
            ) : null}
          </React.Fragment>
        );
      })}
    </div>
  );
}
