/** A `Retry-After` header in ms, from seconds or a date, or null if there isn't a usable one. */
export function retryAfterMs(header) {
  if (!header) return null;
  const ms = Number.isFinite(Number(header)) ? Number(header) * 1_000 : Date.parse(header) - Date.now();
  return Number.isNaN(ms) ? null : Math.max(0, ms);
}
