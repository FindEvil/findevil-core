/**
 * Deep-links into the org Search module (`/organization/{id}/search`).
 */

export type OrgSearchHrefOpts = {
  /** Prefill classic search `q`. */
  q?: string;
  /** Hostname / system_name equality filter (`hs` URL param). */
  host?: string;
  /** Multiple hostnames / system_names matched via escaped OR regex (`hs` URL param). */
  hosts?: string[];
  /**
   * Canonical artifact index filter(s) for SearchResults `index` URL param
   * (e.g. `evtx` or `evtx,mft`). Omitted means all artifacts.
   */
  index?: string | string[];
  /** Extra query params (index, df, doc_id, etc.). */
  params?: Record<string, string | undefined | null>;
};

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Serialize a single equals hostname rule for SearchResults `hs`. */
export function hostnameEqualsHsParam(host: string): string {
  return JSON.stringify([{ op: 'eq', v: host.trim() }]);
}

/** Serialize one or more hostnames for SearchResults `hs` (OR via escaped regex when 2+). */
export function hostnamesHsParam(hosts: string[]): string | null {
  const unique = Array.from(
    new Set(hosts.map((h) => h.trim()).filter(Boolean))
  );
  if (unique.length === 0) return null;
  if (unique.length === 1) return hostnameEqualsHsParam(unique[0]);
  return JSON.stringify([{ op: 'regex', v: unique.map(escapeRegExp).join('|') }]);
}

export function orgSearchHref(
  orgId: string | number,
  opts: OrgSearchHrefOpts = {}
): string {
  const qs = new URLSearchParams();
  if (opts.q != null && opts.q !== '') {
    qs.set('q', opts.q);
  }
  const hsList = opts.hosts && opts.hosts.length > 0
    ? opts.hosts
    : opts.host
      ? [opts.host]
      : [];
  const hsValue = hostnamesHsParam(hsList);
  if (hsValue) {
    qs.set('hs', hsValue);
  }
  if (opts.index != null) {
    const indexes = (Array.isArray(opts.index) ? opts.index : [opts.index])
      .map((s) => s.trim())
      .filter(Boolean);
    if (indexes.length > 0) {
      qs.set('index', indexes.join(','));
    }
  }
  if (opts.params) {
    for (const [key, value] of Object.entries(opts.params)) {
      if (value != null && value !== '') {
        qs.set(key, value);
      }
    }
  }
  const s = qs.toString();
  return `/organization/${orgId}/search${s ? `?${s}` : ''}`;
}

/** Open in ES|QL search (staff hunt UI). Compiled query is `q`; Host is `hs`. */
export function orgEsqlSearchHref(
  orgId: string | number,
  opts: { q: string; host?: string; index?: string }
): string {
  return orgSearchHref(orgId, {
    q: opts.q,
    host: opts.host,
    index: opts.index,
    params: { ql: 'esql' },
  });
}

/**
 * Deep-link to a single forensic document in Search.
 * SearchResults applies `doc_id` / `df` as an `_id` equality filter and searches
 * all artifact indices so alias vs versioned names (evtx vs evtx-v2) still hit.
 */
export function orgSearchDocumentHref(
  orgId: string | number,
  opts: { docId: string; index?: string | null }
): string | null {
  const docId = (opts.docId || '').trim();
  if (!docId) return null;
  const index = (opts.index || '').trim();
  return orgSearchHref(orgId, {
    index: index || undefined,
    params: {
      doc_id: docId,
      df: JSON.stringify([{ f: '_id', op: 'eq', v: docId }]),
    },
  });
}
