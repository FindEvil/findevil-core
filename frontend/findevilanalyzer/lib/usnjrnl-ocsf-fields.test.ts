import { describe, expect, it } from 'vitest';
import {
  USNJRNL_FILTERABLE_FIELDS,
  usnAttributesFromSource,
  usnFilenameFromSource,
  usnMftReferenceFromSource,
  usnReasonFromSource,
} from '@/lib/artifact-filterable-fields';

describe('USN OCSF field helpers', () => {
  const ocsfDoc = {
    file: { name: 'NG1.bat' },
    unmapped: {
      reason: 'FILE_CREATE',
      fileAttributes: 'ARCHIVE',
      mftEntryNumber: 108880,
      mftSeqNumber: 288,
      reference_number: '108880-288',
    },
  };

  it('reads OCSF file.name / unmapped.reason / attributes / mft ref', () => {
    expect(usnFilenameFromSource(ocsfDoc)).toBe('NG1.bat');
    expect(usnReasonFromSource(ocsfDoc)).toBe('FILE_CREATE');
    expect(usnAttributesFromSource(ocsfDoc)).toBe('ARCHIVE');
    expect(usnMftReferenceFromSource(ocsfDoc)).toBe('108880-288');
  });

  it('falls back to legacy top-level fields', () => {
    const legacy = {
      filename: 'old.txt',
      reason: 'CLOSE',
      fileAttributes: 'HIDDEN',
      mftEntryNumber: 1,
      mftSeqNumber: 2,
    };
    expect(usnFilenameFromSource(legacy)).toBe('old.txt');
    expect(usnReasonFromSource(legacy)).toBe('CLOSE');
    expect(usnAttributesFromSource(legacy)).toBe('HIDDEN');
    expect(usnMftReferenceFromSource(legacy)).toBe('1-2');
  });

  it('does not invent Unknown file when OCSF name present', () => {
    expect(usnFilenameFromSource({ filename: undefined })).toBe('Unknown file');
    expect(usnReasonFromSource({})).toBe('Unknown reason');
  });

  it('uses unmapped.reason.keyword for Reason filter chip', () => {
    const reasonField = USNJRNL_FILTERABLE_FIELDS.find((f) => f.id === 'usnjrnl-reason');
    expect(reasonField?.esField).toBe('unmapped.reason.keyword');
  });
});
