/**
 * A HackerOne program's reports, read with the program's own API token.
 *
 * ❗Not the API `hackerone.mjs` reads. That one is a hacker's, and its Basic
 * username is the hacker's handle. This is the program API: the username is the
 * API token's NAME.
 *
 * What the API does, measured rather than read off its docs:
 *   - `filter[program][]` is required, and `page[size]` stops at 100.
 *   - The next page is a whole URL in `links.next`. The last page has an empty `links`.
 *   - It gives no total, and no rate-limit headers: a 429 is the only signal.
 *   - Newest first, in numbered pages. A report arriving mid-run pushes the rest
 *     down, so a row can come back twice. One leaving pulls them up, so the next page
 *     skips a row. The second is why the listing is read again at the end.
 *
 * ❗All or nothing. Everything here either returns the whole answer or throws a
 * `ProgramReadError`. A short list is never returned as if it were complete.
 */

import { printable } from "./api-error.mjs";
import { retryAfterMs } from "./retry-after.mjs";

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
/** How much of HackerOne's message a report carries. Ravn keeps 2000 characters in all. */
const REPORT_WORDS = 1_200;

/**
 * `summary` is one line. `lines` say what HackerOne said, how far it got, what to try.
 * `status` is HackerOne's HTTP status, when an answer was the problem.
 *
 * ❗Those are for the run log. `report` is the whole of it for Ravn, where only the job's
 * owner reads it, so it can hold what a public log can't. Never the token, in either.
 */
export class ProgramReadError extends Error {
  constructor(summary, lines = [], { status, report } = {}) {
    super(summary);
    this.name = "ProgramReadError";
    this.lines = lines.filter(Boolean);
    this.status = status;
    this.report = report ?? [summary, ...this.lines].join("\n");
  }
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

const text = (v) => (typeof v === "string" && v !== "" ? v : null);
const idOf = (v) => (typeof v === "string" || typeof v === "number" ? String(v).trim() : "");
const isDate = (v) => typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v) && !Number.isNaN(Date.parse(v));

/**
 * How the program on a report differs from the one we looked up, or null if it doesn't.
 * ❗Says what kind of difference it is. Never the ids or the handles.
 */
function programDifference(program, onReport) {
  const id = idOf(onReport?.id);
  if (id === program.id) return null;
  if (!onReport) return "The report names no program at all.";
  const handle = text(onReport.attributes?.handle);
  const same = handle?.toLowerCase() === program.handle.toLowerCase();
  const kind = (v) => (/^\d+$/.test(v) ? "a number" : "text");
  return [
    id
      ? `The ids differ: the program lookup gave ${kind(program.id)}, and the report has ${kind(id)}.`
      : "The report's program has no id.",
    handle === null ? "The report gives no handle for it." : `The handles are ${same ? "the same" : "different"}.`,
    `The record types are ${onReport.type === program.type ? "the same" : "different"}.`,
  ].join(" ");
}

/**
 * @param {object} options
 * @param {string} options.name The API token's name.
 * @param {string} options.token
 * @param {string} options.handle The program the job names.
 * @param {string} options.called How to refer to that program in the log.
 * @param {boolean} [options.privateLog] Whether HackerOne's own message may be shown.
 * @param {(line: string) => void} [options.log] ❗Given counts only.
 */
export function programReader({
  name,
  token,
  handle,
  called,
  privateLog = false,
  log = () => {},
  base = API,
  fetchImpl = fetch,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
}) {
  const basic = Buffer.from(`${name}:${token}`).toString("base64");
  const secrets = [token, basic];

  /**
   * What HackerOne said, as a line for the log and one for the report. ❗Its message is somebody else's text and
   * can name a person or a report we haven't read, so no check of ours can clear it for
   * a public log. In a private one, and in the report, it's shown as it came, unless it
   * holds the token.
   */
  const said = (body) => {
    const words = wordsIn(body);
    const shown = printable(words, secrets);
    if (shown === null) return null;
    return {
      log: privateLog ? `HackerOne said: ${shown}` : "HackerOne's own message was left out, because this log may be public.",
      report: `HackerOne said: ${printable(words, secrets, REPORT_WORDS)}`,
    };
  };

  /** One GET, tried again on a 429, a server error or no answer. `at` says where we are. */
  async function get(url, at) {
    const failed = (what, status, words, tries, answered = status) => {
      const summary = `${what} while ${at.step}, page ${at.page}.`;
      const rest = [tries > 1 && `Tried ${tries} times.`, at.soFar, advice(status)].filter(Boolean);
      return new ProgramReadError(summary, [words?.log, ...rest], {
        status: answered,
        report: [summary, words?.report, ...rest].filter(Boolean).join("\n"),
      });
    };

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
            : printable(err.cause?.message || err.message, secrets);
        throw failed(`The connection to HackerOne failed (${why})`, 0, null, tries);
      }

      if (res.ok) {
        try {
          return JSON.parse(body);
        } catch {
          throw failed(`HackerOne answered ${res.status} with something that isn't JSON`, 500, null, tries, res.status);
        }
      }
      if ((res.status === 429 || res.status >= 500) && wait !== undefined) {
        await sleep(Math.min(retryAfterMs(res.headers.get("retry-after")) ?? wait, RETRY_AFTER_CAP_MS));
        continue;
      }
      const what = WHAT[res.status] ?? (res.status >= 500 ? "HackerOne had a server error" : "HackerOne refused the request");
      throw failed(`${what} (HTTP ${res.status})`, res.status, said(body), tries);
    }
  }

  /**
   * HackerOne's own next-page URL, or null on the last page.
   *
   * ❗The token goes to whatever this returns, so it must stay on the same API. And
   * a link we have already followed would never end.
   */
  function nextUrl(body, visited, at) {
    // ❗Not the same as an empty `links`. An answer cut short must not end the listing.
    if (typeof body.links !== "object" || body.links === null || Array.isArray(body.links)) {
      throw new ProgramReadError(`HackerOne didn't say whether there are more pages, while ${at.step}, page ${at.page}.`, [
        at.soFar,
        advice(-1),
      ]);
    }
    const { next } = body.links;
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
    const ids = new Set();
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
      const before = ids.size;
      for (const row of body.data) ids.add(idOf(row?.id));
      if (url && ids.size === before) {
        throw new ProgramReadError(`HackerOne's pages go on without anything new, while ${step}, page ${page}.`, [at.soFar, advice(-1)]);
      }
    }
  }

  /** One row of the report listing, or a stop. */
  function readRow(row, program, at, progress) {
    const stop = (why, ...more) =>
      new ProgramReadError(`${why}, while ${at.step}, page ${at.page}.`, [...more, progress(), advice(-1)]);
    const id = idOf(row?.id);
    const a = row?.attributes ?? {};
    const user = row?.relationships?.reporter?.data;
    const filedAt = a.created_at || a.submitted_at;
    const closedAt = a.closed_at ?? null;

    if (!id || !text(a.state) || !isDate(filedAt) || (closedAt !== null && !isDate(closedAt))) {
      throw stop("HackerOne listed a report with no usable id, state or date");
    }
    const differs = programDifference(program, row.relationships?.program?.data);
    if (differs) throw stop("HackerOne listed a report that isn't marked as this program's", differs);
    return {
      id,
      reporter: idOf(user?.id) ? { id: idOf(user.id), handle: text(user.attributes?.username) } : null,
      filedAt,
      state: a.state,
      mainState: text(a.main_state),
      closedAt,
      title: text(a.title),
    };
  }

  return {
    /** The program's id and handle, as HackerOne gives them. The job's handle only finds it. */
    async program() {
      let found = null;
      await walk("/me/programs", [], "looking up the program", () => null, (rows) => {
        const row = rows.find((r) => text(r?.attributes?.handle)?.toLowerCase() === handle.toLowerCase());
        if (row && idOf(row.id)) found = { id: idOf(row.id), handle: row.attributes.handle, type: row.type };
        return found === null;
      });
      if (!found) {
        const lines = ["HackerOne accepted the token, but that program isn't among the ones it can read.", advice(403)];
        throw new ProgramReadError(`This token can't read ${called}.`, lines, {
          report: [`This token can't read the program "${handle}".`, ...lines].join("\n"),
        });
      }
      return found;
    },

    /**
     * Every report in the program, once each.
     *
     * ❗A row we can't read stops the run. Left out, it would be missing from a
     * signed file that says nothing about it.
     */
    async reports(program, { onReport = () => {}, startedAt = Date.now() } = {}) {
      const path = ["/reports", [["filter[program][]", program.handle]]];
      const reports = new Map();
      const progress = () => `It had read ${reports.size} report(s). None were kept.`;
      await walk(...path, "listing reports", progress, (rows, at) => {
        for (const row of rows) {
          const report = readRow(row, program, at, progress);
          if (!reports.has(report.id)) onReport(report, reports.size + 1);
          // The later copy of a repeated row is the newer reading.
          reports.set(report.id, report);
        }
        log(`Page ${at.page}: ${reports.size} report(s) so far.`);
      });

      // Again, for what a report leaving mid-run would have hidden. Reports filed since
      // the start are left out of it: this export may have them or not.
      log("Reading the list again, to check that nothing was missed.");
      const old = (r) => Date.parse(r.filedAt) < startedAt;
      const again = new Map();
      await walk(...path, "checking the list", progress, (rows, at) => {
        for (const row of rows) {
          const report = readRow(row, program, at, progress);
          again.set(report.id, report);
        }
      });
      const appeared = [...again.values()].filter((r) => old(r) && !reports.has(r.id)).length;
      const gone = [...reports.values()].filter((r) => old(r) && !again.has(r.id)).length;
      if (appeared || gone) {
        throw new ProgramReadError("The program's reports changed while they were being read.", [
          `On a second look, ${appeared} report(s) had appeared and ${gone} had gone, all filed before this run started.`,
          progress(),
          "Run it again. If it keeps happening, pick a quieter time.",
        ]);
      }
      return [...reports.values()];
    },
  };
}
