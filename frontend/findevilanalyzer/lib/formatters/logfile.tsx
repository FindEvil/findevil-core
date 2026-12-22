import React from 'react';
import { ArtifactSource, DetailFormatter, getUnmappedFields } from './types';
import { File } from 'lucide-react';

export const logfileFormatter: DetailFormatter = {
  icon: React.createElement(File, { className: "h-4 w-4 text-cyan-500" }),
  format: (source) => {
    if (!source) return null;

    const data = (source._source as ArtifactSource | undefined) ?? source;
    const unmapped = getUnmappedFields(data);
    const name =
      data.file?.name ??
      (unmapped.reference_number != null ? String(unmapped.reference_number) : '—');
    const redo =
      unmapped.redo_operation != null && String(unmapped.redo_operation).trim() !== ''
        ? String(unmapped.redo_operation)
        : '—';
    const lsn = unmapped.lsn != null ? String(unmapped.lsn) : '';
    const ref =
      (data.reference_number != null && String(data.reference_number)) ||
      (unmapped.reference_number != null ? String(unmapped.reference_number) : '');
    const parent =
      unmapped.parent_reference_number != null
        ? String(unmapped.parent_reference_number)
        : unmapped.pMftEntryNumber != null
          ? String(unmapped.pMftEntryNumber)
          : '';

    return React.createElement(
      "div",
      { className: "flex flex-col gap-1" },
      React.createElement(
        "div",
        { className: "flex items-center gap-2" },
        React.createElement(File, { className: "w-4 h-4 min-w-4 min-h-4 text-cyan-500" }),
        React.createElement("span", { className: "font-medium" }, name)
      ),
      React.createElement(
        "div",
        { className: "text-sm text-gray-600 flex flex-wrap gap-1" },
        React.createElement(
          "span",
          { className: "bg-cyan-100 text-cyan-800 px-2 py-0.5 rounded-full text-xs" },
          redo
        ),
        lsn
          ? React.createElement(
              "span",
              { className: "text-xs text-muted-foreground font-mono" },
              `LSN ${lsn}`
            )
          : null,
        ref
          ? React.createElement(
              "span",
              { className: "text-xs text-muted-foreground font-mono" },
              `MFT ${ref}`
            )
          : null,
        parent
          ? React.createElement(
              "span",
              { className: "text-xs text-muted-foreground font-mono" },
              `parent ${parent}`
            )
          : null
      )
    );
  }
};
