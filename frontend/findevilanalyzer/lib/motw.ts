/**
 * Mark of the Web (Zone.Identifier) parsing — mirrors Rust mft::motw.
 */

export const MOTW_URL_MAX_CHARS = 2048;

export type MotwFields = {
  zoneId: string;
  hostUrl: string;
  referrerUrl: string;
};

export function isZoneIdentifierStream(name: string | null | undefined): boolean {
  return (name || '').trim().toLowerCase() === 'zone.identifier';
}

function truncateUrl(s: string): string {
  const t = s.trim();
  if ([...t].length <= MOTW_URL_MAX_CHARS) return t;
  return [...t].slice(0, MOTW_URL_MAX_CHARS).join('');
}

/** Parse MotW / ZoneTransfer INI-ish text (UTF-8 string). */
export function parseMotwText(text: string): MotwFields {
  const out: MotwFields = { zoneId: '', hostUrl: '', referrerUrl: '' };
  for (const rawLine of text.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (line.charCodeAt(0) === 0xfeff) line = line.slice(1).trim();
    if (!line || line.startsWith('[')) continue;
    const eq = line.indexOf('=');
    if (eq < 0) continue;
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    const keyLower = key.toLowerCase();
    if (keyLower === 'zoneid') out.zoneId = value;
    else if (keyLower === 'hosturl') out.hostUrl = truncateUrl(value);
    else if (keyLower === 'referrerurl') out.referrerUrl = truncateUrl(value);
  }
  return out;
}

/**
 * Decode resident ADS bytes when available as a binary preview, else treat
 * `text` as already-decoded UTF-8 (FileVault text_preview).
 */
export function parseMotwFromPreview(opts: {
  textPreview?: string | null;
  streamName?: string | null;
}): MotwFields | null {
  if (!isZoneIdentifierStream(opts.streamName)) return null;
  const text = (opts.textPreview || '').trim();
  if (!text) return null;
  const fields = parseMotwText(text);
  if (!fields.zoneId && !fields.hostUrl && !fields.referrerUrl) return null;
  return fields;
}
