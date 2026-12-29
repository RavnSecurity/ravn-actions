/**
 * Why a step stopped, left for the step that tells Ravn.
 *
 * ❗Not the same text as the run log's. Only the job's owner reads a report, so it holds
 * the source's own words even when the log, which may be public, had to leave them out.
 * A token is in neither.
 */

import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { WITHHELD } from "./api-error.mjs";

const path = () => (process.env.RUNNER_TEMP ? join(process.env.RUNNER_TEMP, "ravn-failure.json") : null);

/**
 * `log` is what the log was given, and `report` what Ravn gets, when that says more.
 * Never throws: failing to leave a note must not replace the failure.
 */
export function noteFailure({ status, log, report = log }) {
  if (!path()) return;
  try {
    const saysMore = report !== log && !report.includes(WITHHELD);
    writeFileSync(path(), JSON.stringify({ message: report, saysMore, ...(status ? { status: String(status) } : {}) }));
  } catch {
    /* the report then says which step stopped, without its reason */
  }
}

/** The note, once: it can name a reporter, so it's removed as it's read. */
export function takeFailure() {
  try {
    const note = JSON.parse(readFileSync(path(), "utf8"));
    rmSync(path(), { force: true });
    return note;
  } catch {
    return null;
  }
}
