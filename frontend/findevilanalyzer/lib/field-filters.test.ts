import { describe, expect, it } from 'vitest';
import {
  HOSTNAME_ES_FIELD,
  appendFieldFilter,
  decodeFieldFilterParam,
  fieldFilterKind,
  listFilterableFieldOptions,
  mergeUrlFieldFilters,
  parseFieldFilterRulesParam,
  parseHostnameRulesParam,
  replaceFieldFilter,
  serializeFieldFilterRules,
  valueAfterFieldChange,
} from './field-filters';

describe('field filter URL df param', () => {
  it('serializes plain JSON for URLSearchParams (no pre-encode)', () => {
    const raw = serializeFieldFilterRules([
      { id: '1', field: 'metadata.event_code', op: 'eq', value: '1024' },
    ]);
    expect(raw).toBe(
      JSON.stringify([{ f: 'metadata.event_code', op: 'eq', v: '1024' }])
    );
    expect(raw?.includes('%')).toBe(false);
  });

  it('parses single-encoded searchParams values', () => {
    const once = encodeURIComponent(
      JSON.stringify([{ f: 'metadata.event_code', op: 'eq', v: '1024' }])
    );
    // Simulate searchParams.get (one decode)
    const fromGet = decodeURIComponent(once);
    const rules = parseFieldFilterRulesParam(fromGet);
    expect(rules).toHaveLength(1);
    expect(rules[0]?.field).toBe('metadata.event_code');
    expect(rules[0]?.value).toBe('1024');
  });

  it('parses double-encoded copied links (%255B…)', () => {
    const payload = JSON.stringify([
      { f: 'metadata.event_code', op: 'eq', v: '1024' },
    ]);
    const doubleEncoded = encodeURIComponent(encodeURIComponent(payload));
    // Browser/Next gives one decode → still percent-encoded
    const fromGet = decodeURIComponent(doubleEncoded);
    expect(fromGet.startsWith('%')).toBe(true);
    expect(decodeFieldFilterParam(fromGet).startsWith('[')).toBe(true);
    const rules = parseFieldFilterRulesParam(fromGet);
    expect(rules).toHaveLength(1);
    expect(rules[0]?.op).toBe('eq');
    expect(rules[0]?.value).toBe('1024');
  });
});

describe('mergeUrlFieldFilters (hs + df)', () => {
  it('reads JSON hs as system_name Field filters', () => {
    const hs = JSON.stringify([{ op: 'ne', v: 'WS-01' }]);
    const rules = mergeUrlFieldFilters(null, hs);
    expect(rules).toHaveLength(1);
    expect(rules[0]?.field).toBe(HOSTNAME_ES_FIELD);
    expect(rules[0]?.op).toBe('ne');
    expect(rules[0]?.value).toBe('WS-01');
  });

  it('reads legacy +/- hs tokens', () => {
    const hs = `+${encodeURIComponent('WS-01')},-${encodeURIComponent('HOST-A')}`;
    const parsed = parseHostnameRulesParam(hs);
    expect(parsed).toEqual([
      expect.objectContaining({ op: 'eq', value: 'WS-01' }),
      expect.objectContaining({ op: 'ne', value: 'HOST-A' }),
    ]);
  });

  it('dedupes the same system_name rule from df and hs', () => {
    const df = JSON.stringify([{ f: 'system_name', op: 'ne', v: 'WS-01' }]);
    const hs = JSON.stringify([{ op: 'ne', v: 'WS-01' }]);
    expect(mergeUrlFieldFilters(df, hs)).toHaveLength(1);
  });
});

describe('valueAfterFieldChange', () => {
  it('keeps the value when kind is unchanged (string → string)', () => {
    expect(
      valueAfterFieldChange('system_name', 'metadata.log_name', 'WS-01')
    ).toBe('WS-01');
  });

  it('clears the value when kind changes (string → boolean)', () => {
    expect(valueAfterFieldChange('system_name', 'is_deleted', 'WS-01')).toBe('');
  });

  it('clears a typed value when the first field pick is not a string', () => {
    expect(valueAfterFieldChange('', 'is_deleted', 'WS-01')).toBe('');
  });

  it('keeps a typed value when the first field pick is a string', () => {
    expect(valueAfterFieldChange('', 'system_name', 'WS-01')).toBe('WS-01');
  });

  it('treats unknown fields as string', () => {
    expect(fieldFilterKind('system_name')).toBe('string');
    expect(fieldFilterKind('not_a_real_field')).toBe('string');
  });
});

describe('append and replace Field filters', () => {
  it('does not append a duplicate field+op+value', () => {
    const first = appendFieldFilter([], 'system_name', 'ne', 'WS-01');
    const again = appendFieldFilter(first, 'system_name', 'ne', 'WS-01');
    expect(again).toHaveLength(1);
    expect(again[0]?.id).toBe(first[0]?.id);
  });

  it('replace collapsing onto an existing badge keeps one', () => {
    const a = appendFieldFilter([], 'system_name', 'ne', 'WS-01');
    const both = appendFieldFilter(a, 'type', 'eq', 'key');
    const collapsed = replaceFieldFilter(both, both[1]!.id, {
      field: 'system_name',
      op: 'ne',
      value: 'WS-01',
    });
    expect(collapsed).toHaveLength(1);
    expect(collapsed[0]?.field).toBe('system_name');
  });
});

describe('listFilterableFieldOptions', () => {
  it('puts system_name first and includes registry chip fields', () => {
    const opts = listFilterableFieldOptions(['_id']);
    expect(opts[0]?.esField).toBe(HOSTNAME_ES_FIELD);
    expect(opts.some((o) => o.esField === 'metadata.event_code')).toBe(true);
    expect(opts.some((o) => o.esField === '_id')).toBe(true);
  });

  it('does not offer _id unless it is already on a Field filter', () => {
    expect(listFilterableFieldOptions().some((o) => o.esField === '_id')).toBe(
      false
    );
  });
});

