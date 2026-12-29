#!/usr/bin/env node
/**
 * Tell Ravn that this run stopped, and why, so the import's page doesn't wait for it.
 *
 * ❗Always exits 0. The run has already failed for a reason of its own, and a report that
 * doesn't get through is a warning under it, never the error.
 *
 * ❗Only the job's owner reads it, so it holds the source's own words, and Ravn's, even
 * when the log had to leave them out. Never a token. This step's own log says only that
 * there's more to read, and only once Ravn has it.
 *
 * Usage: node scripts/report-failure.mjs
 *   RAVN_STEPS                     GitHub's `steps` context, as JSON
 *   RAVN_JOB_ID, RAVN_BASE_URL, RAVN_DEV_BASE_URL, ACTIONS_ID_TOKEN_REQUEST_*
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { printable, WITHHELD } from "./lib/api-error.mjs";
import { resolveBaseUrl } from "./lib/base-url.mjs";
import { takeFailure } from "./lib/failure-note.mjs";
import { codeOf, sendToRavn } from "./lib/ravn-send.mjs";

/** The steps that can stop an export after its job was fetched, by id, in order. */
const STEPS = {
  export: "Export the program",
  sign: "Sign the file",
  bundle: "Put the file and its signature together",
  deliver: "Send the file to Ravn",
  upload: "Leave the file on the run",
};

/** Short: a cancelled run has five minutes before GitHub ends it. */
const WAITS_MS = [2_000, 10_000];
const MAX_WAIT_MS = 60_000;
const TIMEOUT_MS = 20_000;

/** The signing tools' last words. They're in the log too, and hold nothing from the file. */
function signingSaid() {
  try {
    const lines = readFileSync(join(process.env.RUNNER_TEMP, "sign.log"), "utf8").split("\n").filter((l) => l.trim());
    return lines.slice(-5).join("\n");
  } catch {
    return "";
  }
}

const JWT = /\beyJ[\w-]+\.[\w-]+/;
/** ❗The runner masks a token in the log, but not in a file we read back. */
const holdsToken = (text) =>
  JWT.test(text) || printable(text, [process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN])=== WITHHELD;

function failure() {
  const steps = JSON.parse(process.env.RAVN_STEPS);
  const outcome = (id) => steps[id]?.outcome;
  // Cancelled after the file was handed over. The export itself didn't fail.
  if (outcome("deliver") === "success" || outcome("upload") === "success") return null;

  const id = Object.keys(STEPS).find((s) => ["failure", "cancelled"].includes(outcome(s)));
  const step = id && { step: STEPS[id] };
  const note = takeFailure();
  if (note) return { ...step, ...note };
  if (!id || outcome(id) === "cancelled") {
    return { ...step, message: "The run was cancelled, or it reached its time limit, before the export finished." };
  }
  const said = id === "sign" ? signingSaid() : "";
  if (said && !holdsToken(said)) return { ...step, message: `Signing the file failed.\n${said}` };
  return { ...step, message: "This step failed. Its reason is in the run's log on GitHub." };
}

async function main() {
  const found = failure();
  if (!found) return console.log("The file was handed over before the run stopped, so there's no failure to report.");
  let { saysMore = false, ...report } = found;
  if (holdsToken(report.message)) {
    report.message = "The reason was left out, because it holds a credential.";
    saysMore = false;
  }
  // Ravn's own limit. Cut here too, so a long one still fits in the request.
  report.message = report.message.slice(0, 2000).toWellFormed();

  const sent = await sendToRavn(`${resolveBaseUrl()}/attestations/failure`, {
    jobId: process.env.RAVN_JOB_ID.trim(),
    body: JSON.stringify(report),
    waits: WAITS_MS,
    timeoutMs: TIMEOUT_MS,
    maxWaitMs: MAX_WAIT_MS,
  });
  if (sent.status === 200) {
    return console.log(`Ravn was told why this run stopped.${saysMore ? " The full reason is on the import's page in Ravn." : ""}`);
  }
  warn(sent.why ?? `It answered HTTP ${sent.status}${codeOf(sent.body)}.`);
}

const warn = (why) =>
  console.log(`::warning::Ravn couldn't be told that this run stopped. ${why.split("\n")[0]} The error to fix is the one above.`);

main().catch((e) => warn(`Unexpected ${e?.name ?? "error"}.`));
