/**
 * A failed API call, in two parts that go to different places.
 *
 * - `message`: which call failed and its status. Written by us, so it can go
 *   anywhere, the signed digest included.
 * - `detail`: the API's own words. ❗Run log only. It is somebody else's text
 *   and can name things the digest promises to leave out, such as a private
 *   organization.
 */
export class ApiError extends Error {
  constructor(message, { status = 0, detail = null, rateLimited = false } = {}) {
    super(message);
    this.name = "ApiError";
    /** HTTP status, or 0 when there was no response. */
    this.status = status;
    this.detail = detail;
    this.rateLimited = rateLimited;
  }
}

/** GitHub tokens of any kind, on top of the exact secrets the caller passes in. */
const TOKEN_SHAPED = /\b(?:gh[a-z]_[A-Za-z0-9_]+|github_pat_\w+)/;
const MAX_DETAIL = 300;

/**
 * An API's own message, made safe to print, or null if it sent none.
 *
 * ❗Withheld whole if it holds a credential, rather than edited around it. The
 * check runs before the cut to length, so a cut token cannot slip past.
 */
export function printable(text, secrets = []) {
  if (typeof text !== "string") return null;
  // One line, and no `##[`: the runner reads both as places a command can start.
  const line = text.replace(/[\s\u0000-\u001f\u007f-\u009f]+/g, " ").replaceAll("##[", "## [").trim();
  if (!line) return null;
  if (TOKEN_SHAPED.test(line) || secrets.some((s) => s && (text.includes(s) || line.includes(s)))) {
    return "(message withheld: it contains a credential)";
  }
  return line.length > MAX_DETAIL ? `${line.slice(0, MAX_DETAIL)}…` : line;
}

/** An error for the run log: what failed, then what the API said about it. */
export const forLog = (err) => (err?.detail ? `${err.message}: ${err.detail}` : err.message);
