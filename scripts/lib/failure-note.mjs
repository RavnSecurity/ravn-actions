/**
 * Why a step stopped, left for the step that tells Ravn.
 *
 * ❗Holds what the run log was given, word for word, so the report can't say anything
 * the log had to leave out.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const path = () => (process.env.RUNNER_TEMP ? join(process.env.RUNNER_TEMP, "ravn-failure.json") : null);

/** Never throws: failing to leave a note must not replace the failure. */
export function noteFailure({ status, message }) {
  if (!path()) return;
  try {
    writeFileSync(path(), JSON.stringify({ message, ...(status ? { status: String(status) } : {}) }));
  } catch {
    /* the report then says which step stopped, without its reason */
  }
}

export function readFailure() {
  try {
    return JSON.parse(readFileSync(path(), "utf8"));
  } catch {
    return null;
  }
}
