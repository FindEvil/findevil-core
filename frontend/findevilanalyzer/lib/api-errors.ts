/**
 * User-visible messages from failed API responses (DRF `detail`, field errors, app `error`).
 */

export function messageFromApiErrorBody(
  data: unknown,
  status: number,
  fallback: string
): string {
  if (data && typeof data === "object") {
    const d = data as Record<string, unknown>;
    if (typeof d.error === "string" && d.error.trim()) {
      return d.error.trim();
    }
    if (typeof d.detail === "string" && d.detail.trim()) {
      return d.detail.trim();
    }
    if (Array.isArray(d.detail) && d.detail.length > 0) {
      const first = d.detail[0];
      if (typeof first === "string" && first.trim()) {
        return first.trim();
      }
      if (first && typeof first === "object") {
        const msg = (first as { message?: string }).message;
        if (typeof msg === "string" && msg.trim()) {
          return msg.trim();
        }
      }
    }
    const nfe = d.non_field_errors;
    if (Array.isArray(nfe) && typeof nfe[0] === "string" && nfe[0].trim()) {
      return nfe[0].trim();
    }
    for (const [key, val] of Object.entries(d)) {
      if (key === "detail" || key === "error") {
        continue;
      }
      if (Array.isArray(val) && val.length > 0 && typeof val[0] === "string") {
        return `${key}: ${val[0]}`;
      }
    }
  }
  return status ? `${fallback} (HTTP ${status})` : fallback;
}

export type ParsedApiBody<T = unknown> =
  | { parseOk: true; data: T }
  | { parseOk: false; rawText: string };

/**
 * Parse JSON body; on failure keep raw text for error messaging.
 */
export function parseApiResponseBody<T = unknown>(text: string): ParsedApiBody<T> {
  const trimmed = text.trim();
  if (!trimmed) {
    return { parseOk: true, data: {} as T };
  }
  try {
    return { parseOk: true, data: JSON.parse(trimmed) as T };
  } catch {
    return { parseOk: false, rawText: text };
  }
}

/**
 * Message for a non-OK response after reading `res.text()` once.
 */
export function messageFromFailedApiResponse(
  status: number,
  responseText: string,
  parsed: ParsedApiBody<unknown>,
  fallback: string
): string {
  if (!parsed.parseOk) {
    const oneLine = parsed.rawText.replace(/\s+/g, " ").trim().slice(0, 280);
    const looksHtml =
      /^\s*</.test(parsed.rawText) ||
      oneLine.toLowerCase().includes("<html") ||
      oneLine.toLowerCase().includes("<!doctype");
    if (looksHtml) {
      return `${fallback} (HTTP ${status}). The server returned HTML instead of JSON—check NEXT_PUBLIC_API_URL and sign-in.`;
    }
    return oneLine
      ? `${fallback} (HTTP ${status}): ${oneLine}`
      : `${fallback} (HTTP ${status})`;
  }
  return messageFromApiErrorBody(parsed.data, status, fallback);
}
