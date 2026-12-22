/**
 * Browser-facing search uses Django proxy endpoints (JWT via apiFetch), not direct Elasticsearch.
 * Next.js rewrites `/api/*` to the backend when not using NEXT_PUBLIC_API_URL.
 */

export const SEARCH_DSL_PATH = '/api/search/dsl';
export const SEARCH_ESQL_PATH = '/api/search/esql';
export const SEARCH_UPDATE_PATH = '/api/search/update';
export const SEARCH_BULK_UPDATE_PATH = '/api/search/bulk-update';

/** Build POST JSON body for {@link SEARCH_DSL_PATH}. */
export function buildDslProxyPayload(
  esSearchBody: Record<string, unknown>,
  indexPattern?: string | null
): { body: Record<string, unknown>; indices?: string } {
  const trimmed = indexPattern?.trim();
  if (!trimmed || trimmed === '*' || trimmed === '_all') {
    return { body: esSearchBody };
  }
  return { indices: trimmed, body: esSearchBody };
}
