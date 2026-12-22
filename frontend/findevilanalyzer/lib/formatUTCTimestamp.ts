/** UTC-ish display for `@timestamp` strings (matches search table / CSV export). */
export function formatUTCTimestamp(timestamp: string | undefined): string {
  if (!timestamp) return '';
  const [datePart, timePart] = timestamp.split('T');
  if (!timePart) return datePart;

  const timeOnly = timePart.split(/[.+-]/)[0].replace(/Z$/i, '');
  return `${datePart} ${timeOnly}`;
}
