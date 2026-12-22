import { describe, expect, it } from 'vitest';
import {
  buildClassicSearchQueryClause,
  escapeEsWildcardLiteral,
  searchBlobWildcardPatterns,
  splitClassicSearchTerms,
} from './classic-search-query';

function wildcardValues(clause: object): string[] {
  const raw = JSON.stringify(clause);
  const values: string[] = [];
  for (const match of raw.matchAll(/"value":"([^"]+)"/g)) {
    values.push(match[1]);
  }
  return values;
}

describe('escapeEsWildcardLiteral', () => {
  it('leaves a filename like 1.exe unchanged', () => {
    expect(escapeEsWildcardLiteral('1.exe')).toBe('1.exe');
  });

  it('escapes wildcard metacharacters so they stay literal', () => {
    expect(escapeEsWildcardLiteral('a*b?c\\d')).toBe('a\\*b\\?c\\\\d');
  });
});

describe('splitClassicSearchTerms', () => {
  it('treats unquoted 1.exe as one literal term', () => {
    expect(splitClassicSearchTerms('1.exe')).toEqual(['1.exe']);
  });

  it('ANDs whitespace-separated unquoted terms', () => {
    expect(splitClassicSearchTerms('  1.exe cmd.exe  ')).toEqual([
      '1.exe',
      'cmd.exe',
    ]);
  });

  it('keeps quoted text as a single literal, including spaces', () => {
    expect(splitClassicSearchTerms('"hello world"')).toEqual(['hello world']);
    expect(splitClassicSearchTerms("'1.exe'")).toEqual(['1.exe']);
  });
});

describe('buildClassicSearchQueryClause', () => {
  it('uses wildcard substring search on search_blob.wildcard and gates text-only fallback behind missing wildcard subfield', () => {
    const clause = buildClassicSearchQueryClause('1.exe') as {
      bool: {
        should: [
          { wildcard: Record<string, unknown> },
          {
            bool: {
              filter: object[];
              must_not: object[];
            };
          },
          {
            bool: {
              must_not: object[];
              should: object[];
            };
          },
        ];
      };
    };
    const raw = JSON.stringify(clause);
    expect(clause.bool.should[0].wildcard['search_blob.wildcard']).toEqual({
      value: '*1.exe*',
      case_insensitive: true,
    });
    expect(raw).not.toContain('multi_match');
    expect(clause.bool.should[1].bool.must_not).toEqual([
      { exists: { field: 'search_blob.wildcard' } },
    ]);
    expect(clause.bool.should[1].bool.filter).toEqual([
      { exists: { field: 'search_blob' } },
      { match_phrase: { search_blob: '1.exe' } },
    ]);
    expect(wildcardValues(clause).every((value) => value === '*1.exe*')).toBe(
      true
    );
  });

  it('does not emit a pattern that would match (1).exe as 1.exe', () => {
    const [pattern] = wildcardValues(buildClassicSearchQueryClause('1.exe'));
    const flashInstaller = 'install_flashplayer11x32_mssd_aih(1).exe';
    const winsxsShort = 'C:/Windows/WinSxS/Temp/InFlight/215338~1/crl-set';
    expect(flashInstaller.includes('1.exe')).toBe(false);
    expect(winsxsShort.includes('1.exe')).toBe(false);
    expect(pattern).toBe('*1.exe*');
    expect('payload1.exe'.includes('1.exe')).toBe(true);
    expect('1.exe'.includes('1.exe')).toBe(true);
  });

  it('requires every unquoted term to appear', () => {
    const clause = buildClassicSearchQueryClause('1.exe cmd.exe') as {
      bool: { must: object[] };
    };
    expect(clause.bool.must).toHaveLength(2);
    expect(JSON.stringify(clause.bool.must[0])).toContain('*1.exe*');
    expect(JSON.stringify(clause.bool.must[1])).toContain('*cmd.exe*');
  });

  it('uses search_blob.wildcard for modern docs, match_phrase for text-only search_blob, and .keyword fallback for missing search_blob', () => {
    const clause = buildClassicSearchQueryClause('mimikatz') as {
      bool: {
        should: [
          { wildcard: Record<string, unknown> },
          {
            bool: {
              filter: object[];
              must_not: Array<{ exists: { field: string } }>;
            };
          },
          {
            bool: {
              must_not: Array<{ exists: { field: string } }>;
              should: Array<{ wildcard: Record<string, unknown> }>;
              minimum_should_match: number;
            };
          },
        ];
        minimum_should_match: number;
      };
    };

    expect(clause.bool.minimum_should_match).toBe(1);
    expect(clause.bool.should).toHaveLength(3);
    expect(clause.bool.should[0].wildcard['search_blob.wildcard']).toEqual({
      value: '*mimikatz*',
      case_insensitive: true,
    });

    const textOnlyFallback = clause.bool.should[1].bool;
    expect(textOnlyFallback.must_not).toEqual([
      { exists: { field: 'search_blob.wildcard' } },
    ]);
    expect(textOnlyFallback.filter).toEqual([
      { exists: { field: 'search_blob' } },
      { match_phrase: { search_blob: 'mimikatz' } },
    ]);

    const legacyFallback = clause.bool.should[2].bool;
    expect(legacyFallback.must_not).toEqual([{ exists: { field: 'search_blob' } }]);
    expect(legacyFallback.minimum_should_match).toBe(1);
    expect(legacyFallback.should).toHaveLength(14);
    expect(
      legacyFallback.should.every((item) => {
        const key = Object.keys(item.wildcard)[0];
        return key.endsWith('.keyword');
      })
    ).toBe(true);
  });

  it('matches both raw and JSON-escaped backslash forms in search_blob.wildcard', () => {
    expect(searchBlobWildcardPatterns('mimikatz')).toEqual(['*mimikatz*']);
    expect(searchBlobWildcardPatterns('CurrentVersion\\Run')).toEqual([
      '*CurrentVersion\\\\Run*',
      '*CurrentVersion\\\\\\\\Run*',
    ]);

    const clause = buildClassicSearchQueryClause('CurrentVersion\\Run') as {
      bool: {
        should: Array<{ wildcard?: Record<string, { value: string }> }>;
      };
    };
    const blobWildcards = clause.bool.should
      .filter((c) => c.wildcard?.['search_blob.wildcard'])
      .map((c) => c.wildcard!['search_blob.wildcard'].value);
    expect(blobWildcards).toEqual([
      '*CurrentVersion\\\\Run*',
      '*CurrentVersion\\\\\\\\Run*',
    ]);
  });
});
