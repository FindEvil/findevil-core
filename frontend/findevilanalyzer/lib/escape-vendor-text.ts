/**
 * Escape untrusted vendor strings for any HTML-ish sink.
 *
 * React text nodes already escape; use this when composing attributes or
 * when a future path might interpolate into HTML. SentinelOne titles and
 * descriptions must never execute as markup (AC 16).
 */
export function escapeVendorText(value: string): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
