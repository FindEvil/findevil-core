export const SEARCH_UNAVAILABLE_MESSAGE = "Search is unavailable right now.";

export const TIMELINE_UNAVAILABLE_MESSAGE =
  "The incident timeline is unavailable right now.";

/**
 * One sentence for a failed search or timeline load.
 * Server bodies, including HTML error pages, are never shown.
 */
export function analystLoadErrorMessage(
  surface: "search" | "timeline",
  rawBody?: string | null
): string {
  const sentence =
    surface === "search"
      ? SEARCH_UNAVAILABLE_MESSAGE
      : TIMELINE_UNAVAILABLE_MESSAGE;
  // Server pages (HTML) and API text are never shown. One sentence either way.
  if (typeof rawBody === "string" && /<!doctype|<html/i.test(rawBody)) {
    return sentence;
  }
  return sentence;
}
