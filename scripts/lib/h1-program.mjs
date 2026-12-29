/**
 * A HackerOne program's reports, read with the program's own API token.
 *
 * ❗Not the API `hackerone.mjs` reads. That one is a hacker's, and its Basic
 * username is the hacker's handle. This is the program API: the username is the
 * API token's NAME.
 *
 * What the API does, measured rather than read off its docs:
 *   - `filter[program][]` is required, and `page[size]` stops at 100.
 *   - The next page is a whole URL in `links.next`. The last page has none.
 *   - It gives no total, and no rate-limit headers: a 429 is the only signal.
 *   - Newest first. A report arriving mid-run pushes the rest down, so a row can
 *     come back twice.
 *
 * ❗All or nothing. Everything here either returns the whole answer or throws a
 * `ProgramReadError`. A short list is never returned as if it were complete.
 */

import { CREDENTIAL_WITHHELD, printable, urlDecoded } from "./api-error.mjs";

/**
 * Overridable so the tests can use a loopback mock. ❗The workflow never sets it,
 * and it must never become an input, a secret or a config key: whatever answers
 * here is what gets signed. test/export-workflow.test.mjs checks that.
 */
const API = process.env.RAVN_H1_API || "https://api.hackerone.com/v1";

const PAGE_SIZE = 100;
const TIMEOUT_MS = 30_000;
/** Waits between tries. Every call is a GET, so asking again is safe. */
const RETRY_DELAYS_MS = [1_000, 4_000, 15_000];
const RETRY_AFTER_CAP_MS = 60_000;

/** `summary` is one line. `lines` say what HackerOne said, how far it got, what to try. */
export class ProgramReadError extends Error {
  constructor(summary, lines = []) {
    super(summary);
    this.name = "ProgramReadError";
    this.lines = lines.filter(Boolean);
  }
}

/**
 * HackerOne's own words, made safe for a log that may be public, or null.
 *
 * A credential anywhere in them withholds the lot (`printable`). Names we have
 * read, anything addressed like a report, and any long number are replaced.
 *
 * ❗The credential check runs first, on the text as it came. Replacing first could
 * break a token into a piece the check no longer recognises.
 */
export function safeWords(text, { secrets = [], names = new Set(), ids = new Set() } = {}) {
  const checked = printable(text, secrets);
  if (checked === null || checked === CREDENTIAL_WITHHELD) return checked;
  const hidden = (word) => {
    if (ids.has(word)) return "[number]";
    return names.has(word.toLowerCase()) ? "[name]" : word;
  };
  const cleaned = urlDecoded(urlDecoded(text))
    .replace(/hackerone\.com\/[^\s"'<>]*/gi, "hackerone.com/[…]")
    .replace(/@[\w.-]+/g, "@[name]")
    .replace(/[\w.-]*\w/g, hidden)
    .replace(/[\w-]+/g, hidden)
    .replace(/\d{4,}/g, "[number]");
  return printable(cleaned, secrets);
}

/** The message in an error body: HackerOne's `errors`, a proxy's page title, or plain text. */
function wordsIn(text) {
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    if (!/<\w+[^>]*>/.test(text)) return text;
    return text.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1] ?? null;
  }
  const said = [body?.errors ?? []]
    .flat()
    .map((e) => [e?.detail, e?.title].find((t) => typeof t === "string" && t))
    .filter(Boolean);
  return said.length ? said.join("; ") : ([body?.message, body?.error].find((t) => typeof t === "string") ?? null);
}

function advice(status) {
  if (status === 401) {
    return (
      "Check both secrets. H1_PROGRAM_API_NAME is the API token's name, not a username, and " +
      "H1_PROGRAM_API_TOKEN is its value. A revoked token gives the same answer."
    );
  }
  if (status === 403) {
    return (
      "The token works, but its group can't read this. Usually missing: read access to this " +
      "program's reports. Add the program to the token's group in HackerOne."
    );
  }
  if (status === 404) {
    return (
      "HackerOne has no such program, or won't say it exists. Check the program named in Ravn, " +
      "and that the token's group has access to it."
    );
  }
  if (status === 429) return "HackerOne is limiting this token. Wait a while, then run it again.";
  if (status >= 500) return "HackerOne is having trouble. The token isn't the problem. Run it again later.";
  if (status === 0) return "Nothing came back from HackerOne. Run it again.";
  return "This looks like a fault in the export, not in your setup. Please report it to Ravn.";
}

const WHAT = {
  401: "HackerOne refused the token",
  403: "HackerOne refused access",
  404: "HackerOne found nothing",
  429: "HackerOne is rate-limiting this run",
};

/** `Retry-After` in ms, from seconds or a date, or null. */
function retryAfterMs(header) {
  if (!header) return null;
  const ms = Number.isFinite(Number(header)) ? Number(header) * 1_000 : Date.parse(header) - Date.now();
  return Number.isNaN(ms) ? null : Math.min(Math.max(0, ms), RETRY_AFTER_CAP_MS);
}

const text = (v) => (typeof v === "string" && v !== "" ? v : null);
const idOf = (v) => (typeof v === "string" || typeof v === "number" ? String(v).trim() : "");
const isDate = (v) => typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v) && !Number.isNaN(Date.parse(v));

/**
 * @param {object} options
 * @param {string} options.name The API token's name.
 * @param {string} options.token
 * @param {string} options.handle The program the job names.
 * @param {string} options.called How to refer to that program in a message.
 * @param {(line: string) => void} [options.log] ❗Given counts only.
 */
export function programReader({
  name,
  token,
  handle,
  called,
  log = () => {},
  base = API,
  fetchImpl = fetch,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
}) {
  const basic = Buffer.from(`${name}:${token}`).toString("base64");
  const seen = { secrets: [token, basic], names: new Set([handle.toLowerCase()]), ids: new Set() };

  /** One GET, tried again on a 429, a server error or no answer. `at` says where we are. */
  async function get(url, at) {
    const failed = (what, status, said, tries) =>
      new ProgramReadError(`${what} while ${at.step}, page ${at.page}.`, [
        said && `HackerOne said: ${said}`,
        tries > 1 && `Tried ${tries} times.`,
        at.soFar,
        advice(status),
      ]);

    for (let tries = 1; ; tries++) {
      const wait = RETRY_DELAYS_MS[tries - 1];
      let res;
      let body;
      try {
        res = await fetchImpl(url, {
          headers: { authorization: `Basic ${basic}`, accept: "application/json" },
          redirect: "manual",
          signal: AbortSignal.timeout(TIMEOUT_MS),
        });
        body = await res.text();
      } catch (err) {
        if (wait !== undefined) {
          await sleep(wait);
          continue;
        }
        const why =
          err.name === "TimeoutError"
            ? `no answer in ${TIMEOUT_MS / 1000} seconds`
            : printable(err.cause?.message || err.message, seen.secrets);
        throw failed(`The connection to HackerOne failed (${why})`, 0, null, tries);
      }

      if (res.ok) {
        try {
          return JSON.parse(body);
        } catch {
          throw failed(`HackerOne answered ${res.status} with something that isn't JSON`, 500, null, tries);
        }
      }
      if ((res.status === 429 || res.status >= 500) && wait !== undefined) {
        await sleep(retryAfterMs(res.headers.get("retry-after")) ?? wait);
        continue;
      }
      const what = WHAT[res.status] ?? (res.status >= 500 ? "HackerOne had a server error" : "HackerOne refused the request");
      throw failed(`${what} (HTTP ${res.status})`, res.status, safeWords(wordsIn(body), seen), tries);
    }
  }

  /**
   * HackerOne's own next-page URL, or null on the last page.
   *
   * ❗The token goes to whatever this returns, so it must stay on the same API. And
   * a link we have already followed would never end.
   */
  function nextUrl(body, visited, at) {
    const next = body?.links?.next;
    if (next === undefined || next === null || next === "") return null;
    let url = null;
    try {
      url = new URL(next);
    } catch {
      /* refused below */
    }
    const api = new URL(base);
    const refuse = (why) =>
      new ProgramReadError(`HackerOne's link to the next page ${why}, while ${at.step}, page ${at.page}.`, [
        at.soFar,
        advice(-1),
      ]);
    if (url?.origin !== api.origin || !url.pathname.startsWith(`${api.pathname.replace(/\/$/, "")}/`)) {
      throw refuse("doesn't lead back to its API");
    }
    if (visited.has(url.href)) throw refuse("repeats an earlier page");
    return url.href;
  }

  /** Every page of a listing, handed to `onRows` as it arrives. */
  async function walk(path, params, step, progress, onRows) {
    const query = new URLSearchParams([...params, ["page[size]", String(PAGE_SIZE)]]);
    let url = new URL(`${base}${path}?${query}`).href;
    const visited = new Set();
    for (let page = 1; url; page++) {
      visited.add(url);
      const at = { step, page, soFar: progress() };
      const body = await get(url, at);
      // ❗Not `?? []`: an answer with no list in it is not an empty program.
      if (!Array.isArray(body?.data)) {
        throw new ProgramReadError(`HackerOne answered without a list, while ${step}, page ${page}.`, [at.soFar, advice(-1)]);
      }
      if (onRows(body.data, at) === false) return;
      url = nextUrl(body, visited, at);
    }
  }

  return {
    /** The program's id and handle, as HackerOne gives them. The job's handle only finds it. */
    async program() {
      let found = null;
      await walk("/me/programs", [], "looking up the program", () => null, (rows) => {
        const row = rows.find((r) => text(r?.attributes?.handle)?.toLowerCase() === handle.toLowerCase());
        if (row && idOf(row.id)) found = { id: idOf(row.id), handle: row.attributes.handle };
        return found === null;
      });
      if (!found) {
        throw new ProgramReadError(`This token can't read ${called}.`, [
          "HackerOne accepted the token, but that program isn't among the ones it can read.",
          advice(403),
        ]);
      }
      return found;
    },

    /**
     * Every report in the program, once each.
     *
     * ❗A row we can't read stops the run. Left out, it would be missing from a
     * signed file that says nothing about it.
     */
    async reports(program, { onReport = () => {} } = {}) {
      const reports = new Map();
      const progress = () => `It had read ${reports.size} report(s). None were kept.`;
      await walk("/reports", [["filter[program][]", program.handle]], "listing reports", progress, (rows, at) => {
        for (const row of rows) {
          const id = idOf(row?.id);
          const a = row?.attributes ?? {};
          const user = row?.relationships?.reporter?.data;
          const filedAt = a.created_at || a.submitted_at;
          const closedAt = a.closed_at ?? null;

          if (id) seen.ids.add(id);
          if (text(user?.attributes?.username)) seen.names.add(user.attributes.username.toLowerCase());
          const stop = (why) =>
            new ProgramReadError(`${why}, while ${at.step}, page ${at.page}.`, [progress(), advice(-1)]);

          if (!id || !text(a.state) || !isDate(filedAt) || (closedAt !== null && !isDate(closedAt))) {
            throw stop("HackerOne listed a report with no usable id, state or date");
          }
          if (idOf(row.relationships?.program?.data?.id) !== program.id) {
            throw stop("HackerOne listed a report that isn't marked as this program's");
          }
          const report = {
            id,
            reporter: idOf(user?.id) ? { id: idOf(user.id), handle: text(user.attributes?.username) } : null,
            filedAt,
            state: a.state,
            closedAt,
            title: text(a.title),
          };
          if (!reports.has(id)) onReport(report, reports.size + 1);
          // The later copy of a repeated row is the newer reading.
          reports.set(id, report);
        }
        log(`Page ${at.page}: ${reports.size} report(s) so far.`);
      });
      return [...reports.values()];
    },
  };
}
