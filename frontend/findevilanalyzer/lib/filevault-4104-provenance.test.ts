import { describe, expect, it } from 'vitest';
import {
  fileVault4104FragmentSearchHref,
  fileVault4104PrimarySearchHref,
  parseFileVault4104Metadata,
} from '@/lib/filevault-4104-provenance';

describe('filevault-4104-provenance', () => {
  it('parses metadata and builds primary Search href from reassembled_doc_id', () => {
    const meta = parseFileVault4104Metadata({
      script_block_id: 'sb-uid-1',
      reassembly_status: 'complete',
      reassembled_doc_id: 'abc123',
      index: 'evtx',
      source_fragment_ids: ['frag-1', 'frag-2'],
      event_time: '2023-01-15T23:28:25.288Z',
    });
    expect(meta?.script_block_id).toBe('sb-uid-1');
    const href = fileVault4104PrimarySearchHref(6, meta!);
    expect(href).toContain('/organization/6/search?');
    const qs = new URL(href!, 'http://localhost').searchParams;
    expect(qs.get('index')).toBe('evtx');
    expect(qs.get('doc_id')).toBe('abc123');
    expect(JSON.parse(qs.get('df')!)).toEqual([{ f: '_id', op: 'eq', v: 'abc123' }]);
  });

  it('falls back to first fragment id when reassembled_doc_id missing', () => {
    const meta = parseFileVault4104Metadata({
      source_fragment_ids: ['frag-only'],
    });
    const href = fileVault4104PrimarySearchHref(6, meta!);
    const qs = new URL(href!, 'http://localhost').searchParams;
    expect(qs.get('doc_id')).toBe('frag-only');
  });

  it('builds fragment Search href', () => {
    const href = fileVault4104FragmentSearchHref(6, 'frag-9');
    const qs = new URL(href, 'http://localhost').searchParams;
    expect(qs.get('doc_id')).toBe('frag-9');
  });
});
