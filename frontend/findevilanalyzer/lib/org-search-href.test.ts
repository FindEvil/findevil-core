import { describe, expect, it } from 'vitest';
import {
  hostnameEqualsHsParam,
  orgEsqlSearchHref,
  orgSearchDocumentHref,
  orgSearchHref,
} from '@/lib/org-search-href';

describe('orgSearchHref', () => {
  it('builds bare search path', () => {
    expect(orgSearchHref(6)).toBe('/organization/6/search');
  });

  it('adds host equality filter via hs', () => {
    const href = orgSearchHref(6, { host: 'WS-01' });
    expect(href.startsWith('/organization/6/search?')).toBe(true);
    const qs = new URL(href, 'http://localhost').searchParams;
    expect(qs.get('hs')).toBe(hostnameEqualsHsParam('WS-01'));
    expect(JSON.parse(qs.get('hs')!)).toEqual([{ op: 'eq', v: 'WS-01' }]);
  });

  it('supports q and extra params', () => {
    const href = orgSearchHref(6, {
      q: '0xabc',
      host: 'WS-01',
      params: { index: 'evtx' },
    });
    const qs = new URL(href, 'http://localhost').searchParams;
    expect(qs.get('q')).toBe('0xabc');
    expect(qs.get('index')).toBe('evtx');
    expect(qs.get('hs')).toContain('WS-01');
  });

  it('supports index option for shareable artifact filter', () => {
    const href = orgSearchHref(6, { q: 'winscp', index: 'evtx' });
    const qs = new URL(href, 'http://localhost').searchParams;
    expect(qs.get('q')).toBe('winscp');
    expect(qs.get('index')).toBe('evtx');
  });

  it('uses eq for single host in hosts array and escaped regex for multiple hosts', () => {
    const singleHref = orgSearchHref(6, { hosts: ['WS-01', 'WS-01'] });
    const singleQs = new URL(singleHref, 'http://localhost').searchParams;
    expect(JSON.parse(singleQs.get('hs')!)).toEqual([{ op: 'eq', v: 'WS-01' }]);

    const multiHref = orgSearchHref(6, { hosts: ['WS-01.contoso.local', 'DC-01'] });
    const multiQs = new URL(multiHref, 'http://localhost').searchParams;
    expect(JSON.parse(multiQs.get('hs')!)).toEqual([
      { op: 'regex', v: 'WS-01\\.contoso\\.local|DC-01' },
    ]);
  });
});

describe('orgEsqlSearchHref', () => {
  it('opens org Search with ql=esql, compiled query, Host, and index', () => {
    const href = orgEsqlSearchHref(6, {
      q: 'from evtx | where true',
      host: 'WS-01',
      index: 'evtx',
    });
    expect(href.startsWith('/organization/6/search?')).toBe(true);
    const qs = new URL(href, 'http://localhost').searchParams;
    expect(qs.get('ql')).toBe('esql');
    expect(qs.get('q')).toBe('from evtx | where true');
    expect(qs.get('index')).toBe('evtx');
    expect(JSON.parse(qs.get('hs')!)).toEqual([{ op: 'eq', v: 'WS-01' }]);
  });

  it('passes a resolved non-EVTX Artifact index', () => {
    const href = orgEsqlSearchHref(6, {
      q: 'from mft | where true',
      host: 'WS-01',
      index: 'mft',
    });
    const qs = new URL(href, 'http://localhost').searchParams;
    expect(qs.get('ql')).toBe('esql');
    expect(qs.get('index')).toBe('mft');
  });
});

describe('orgSearchDocumentHref', () => {
  it('builds a Search deep-link with _id field filter', () => {
    const href = orgSearchDocumentHref(6, { docId: 'doc-abc', index: 'evtx-v2' });
    expect(href).toContain('/organization/6/search?');
    const qs = new URL(href!, 'http://local.test').searchParams;
    expect(qs.get('doc_id')).toBe('doc-abc');
    expect(qs.get('index')).toBe('evtx-v2');
    expect(JSON.parse(qs.get('df')!)).toEqual([{ f: '_id', op: 'eq', v: 'doc-abc' }]);
  });

  it('returns null when doc id is missing', () => {
    expect(orgSearchDocumentHref(6, { docId: '  ' })).toBeNull();
  });
});
