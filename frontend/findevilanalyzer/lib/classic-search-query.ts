/**
 * Classic search query builder.
 *
 * Unquoted terms behave like Splunk: each whitespace-separated term is a
 * case-insensitive literal substring. `1.exe` matches `foo1.exe` and not
 * `install_...(1).exe`. Quoted input is one literal, including spaces.
 */

export const SEARCHABLE_FIELDS = [
  'FullPath',
  'file.path',
  'file.name',
  'key_path',
  'value_name',
  'message',
  'Event.System.Channel',
  'filename',
  'cmdline',
  'detection_name',
  'service_name',
  'unmapped.navigation_path',
  'data',
  'av_signature',
] as const;

export const LEGACY_KEYWORD_SEARCH_FIELDS = SEARCHABLE_FIELDS.map(
  (field) => `${field}.keyword`
);

/** Indexed whole-string fields used for literal substring (wildcard) search. */
export const LITERAL_SEARCH_FIELDS = [
  'search_blob.wildcard',
  ...LEGACY_KEYWORD_SEARCH_FIELDS,
] as const;

export function escapeEsWildcardLiteral(value: string): string {
  return value.replace(/[\\*?]/g, '\\$&');
}

export function splitClassicSearchTerms(rawSearch: string): string[] {
  const trimmed = rawSearch.trim();
  if (!trimmed) return [];

  const quoted =
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2);

  if (quoted) {
    const inner = trimmed.slice(1, -1).trim();
    return inner ? [inner] : [];
  }

  return trimmed.split(/\s+/).filter(Boolean);
}

export function searchBlobWildcardPatterns(term: string): string[] {
  const rawPattern = `*${escapeEsWildcardLiteral(term)}*`;
  const jsonEscaped = JSON.stringify(term).slice(1, -1);
  if (jsonEscaped === term) {
    return [rawPattern];
  }
  const jsonPattern = `*${escapeEsWildcardLiteral(jsonEscaped)}*`;
  return jsonPattern === rawPattern ? [rawPattern] : [rawPattern, jsonPattern];
}

function literalSubstringClause(term: string): object {
  const rawPattern = `*${escapeEsWildcardLiteral(term)}*`;
  const blobClauses = searchBlobWildcardPatterns(term).map((pattern) => ({
    wildcard: {
      'search_blob.wildcard': {
        value: pattern,
        case_insensitive: true,
      },
    },
  }));
  return {
    bool: {
      should: [
        ...blobClauses,
        {
          bool: {
            filter: [
              { exists: { field: 'search_blob' } },
              { match_phrase: { search_blob: term } },
            ],
            must_not: [{ exists: { field: 'search_blob.wildcard' } }],
          },
        },
        {
          bool: {
            must_not: [{ exists: { field: 'search_blob' } }],
            should: LEGACY_KEYWORD_SEARCH_FIELDS.map((field) => ({
              wildcard: {
                [field]: {
                  value: rawPattern,
                  case_insensitive: true,
                },
              },
            })),
            minimum_should_match: 1,
          },
        },
      ],
      minimum_should_match: 1,
    },
  };
}

/** Primary classic search: Splunk-like literal substring on keyword / wildcard fields. */
export function buildClassicSearchQueryClause(rawSearch: string): object {
  const terms = splitClassicSearchTerms(rawSearch);
  if (terms.length === 0) {
    return { match_all: {} };
  }
  if (terms.length === 1) {
    return literalSubstringClause(terms[0]);
  }
  return {
    bool: {
      must: terms.map(literalSubstringClause),
    },
  };
}
