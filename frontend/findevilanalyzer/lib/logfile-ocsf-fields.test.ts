import { describe, expect, it } from 'vitest';
import {
  ARTIFACT_FILTERABLE_FIELDS,
  LOGFILE_FILTERABLE_FIELDS,
  logfileLsnFromSource,
  logfileParentFrsFromSource,
  logfileRedoFromSource,
  ntfsReferenceFromSource,
} from '@/lib/artifact-filterable-fields';

describe('LogFile filterable fields', () => {
  const ocsfDoc = {
    file: { name: 'example.exe' },
    reference_number: '114608-26',
    unmapped: {
      redo_operation: 'DeleteIndexEntryAllocation',
      lsn: 102309322447,
      mftEntryNumber: 114608,
      mftSeqNumber: 26,
      reference_number: '114608-26',
      pMftEntryNumber: 97684,
      parent_reference_number: '97684',
    },
  };

  it('registers logfile chips for ref, redo, LSN, and parent FRS', () => {
    expect(ARTIFACT_FILTERABLE_FIELDS.logfile).toBe(LOGFILE_FILTERABLE_FIELDS);
    const ids = LOGFILE_FILTERABLE_FIELDS.map((d) => d.id);
    expect(ids).toEqual([
      'logfile-reference_number',
      'logfile-redo',
      'logfile-lsn',
      'logfile-parent-frs',
    ]);
  });

  it('reads OCSF join keys and $I30 parent FRS', () => {
    expect(ntfsReferenceFromSource(ocsfDoc)).toBe('114608-26');
    expect(logfileRedoFromSource(ocsfDoc)).toBe('DeleteIndexEntryAllocation');
    expect(logfileLsnFromSource(ocsfDoc)).toBe('102309322447');
    expect(logfileParentFrsFromSource(ocsfDoc)).toBe('97684');
  });
});
