/**
 * Who can read this run's log: "public", "private", "internal", or empty when
 * nobody said. The workflow sets it from GitHub's own context.
 */
const VISIBILITY = process.env.RAVN_REPO_VISIBILITY ?? "";

/**
 * A failed API call, in parts that go to different places.
 *
 * - `message`: which call failed and its status. Written by us, so it can go
 *   anywhere, the signed digest included.
 * - `detail`: the API's own words. ❗Only in a private repository's run log. It
 *   is somebody else's text and can name things that are not public.
 * - `held`: set instead of `detail` everywhere else. Says how to see the message.
 *
 * ❗The choice is made here rather than where errors are printed, so an error
 * from a public run never holds the API's words at all.
 */
export class ApiError extends Error {
  /**
   * @param {object} [options]
   * @param {number} [options.status] HTTP status, or 0 when there was no response.
   * @param {string} [options.said] The API's own message, as it came.
   * @param {string} [options.cause] Node's reason for getting no response.
   * @param {string[]} [options.secrets] Credentials that must not be printed.
   * @param {string} [options.command] The same call, to run locally.
   */
  constructor(message, { status = 0, said, cause, secrets = [], command, rateLimited = false } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.rateLimited = rateLimited;
    this.detail = printable(cause, secrets);
    this.held = null;
    if (printable(said, secrets) === null) return;
    if (VISIBILITY === "private") this.detail = printable(said, secrets);
    else {
      const why = VISIBILITY === "public" ? "this log is public" : "this log may be public";
      this.held = `The API's full message was held back because ${why}. To see it, run this locally: ${command}`;
    }
  }
}

/** GitHub tokens of any kind, on top of the exact secrets the caller passes in. */
const TOKEN_SHAPED = /\b(?:gh[a-z]_[A-Za-z0-9_]+|github_pat_\w+)/;
const MAX_DETAIL = 300;
/** What `printable` returns in place of a message that holds a credential. */
export const CREDENTIAL_WITHHELD = "(message withheld: it contains a credential)";

/** Undo one round of URL encoding. Unlike `decodeURIComponent`, never throws. */
export const urlDecoded = (s) =>
  s.replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(Number.parseInt(hex, 16)));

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
  // Twice, for a URL quoted inside another URL.
  const once = urlDecoded(text);
  const forms = [text, line, once, urlDecoded(once)];
  if (forms.some((f) => TOKEN_SHAPED.test(f) || secrets.some((s) => s && f.includes(s)))) {
    return CREDENTIAL_WITHHELD;
  }
  return line.length > MAX_DETAIL ? `${line.slice(0, MAX_DETAIL)}…` : line;
}

/** An error for the run log: what failed, then what was said about it, if that can be shown. */
export const forLog = (err) => (err?.detail ? `${err.message}: ${err.detail}` : err.message);

/** Quote one argument of a command somebody will paste into a shell. */
export const shellQuote = (s) => `'${String(s).replaceAll("'", "'\\''")}'`;
