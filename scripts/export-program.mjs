#!/usr/bin/env node
/**
 * Export one HackerOne program: who reported, and how each report was decided.
 *
 * Runs inside the program owner's own Actions run. It asks Ravn for the job,
 * checks the secrets, reads the program, and writes `program-export.json` for the
 * next step to sign.
 *
 * ❗The log gets counts only. It may be public, so we never print a reporter's handle
 * or a report id. In a private repository alone, a failure also names the program and
 * shows HackerOne's own message. The report to Ravn always does, because only the job's
 * owner reads it.
 *
 * ❗All or nothing. The file is written once, at the end. Any failure before that
 * leaves none.
 *
 * Usage: node scripts/export-program.mjs
 *   RAVN_JOB_ID                    the job to run
 *   H1_PROGRAM_API_NAME            the HackerOne API token's name
 *   H1_PROGRAM_API_TOKEN           its value
 *   RAVN_REPO_VISIBILITY           who can read this log
 *   RAVN_BASE_URL, RAVN_DEV_BASE_URL, ACTIONS_ID_TOKEN_REQUEST_*   as in fetch-config.mjs
 */

import { createHash } from "node:crypto";
import { appendFileSync, writeFileSync } from "node:fs";
import { resolveBaseUrl } from "./lib/base-url.mjs";
import { noteFailure } from "./lib/failure-note.mjs";
import { ProgramReadError, programReader } from "./lib/h1-program.mjs";
import {
  DELIVERIES,
  EXPORT_REFUSALS,
  exportText,
  FILE,
  isDecided,
  isJobId,
  jobProblems,
  LIMITS,
  mib,
  rowBytes,
  SECRETS,
  sizesOf,
  tooBig,
} from "./lib/program-export.mjs";
import { die, mintOidcToken, postConfig } from "./lib/ravn-config.mjs";

/** `lines` are for the log. `report` is for Ravn, when it can say more than the log. */
function stop(lines, { status, report } = {}) {
  noteFailure({ status, log: lines.join("\n"), report });
  die([...lines, "", "Nothing was exported, and no file was kept."].join("\n"));
}

/** Tell the workflow's later steps something. */
const output = (name, value) => {
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${value}\n`);
};

async function fetchJob(jobId) {
  let baseUrl;
  try {
    baseUrl = resolveBaseUrl();
  } catch (e) {
    stop([e.message]);
  }
  const { status, body } = await postConfig(baseUrl, await mintOidcToken(), {
    headers: { "Ravn-Job": jobId },
    guidance: EXPORT_REFUSALS,
    portal: "https://apps.ravnsecurity.io",
  });
  // From here on, Ravn is waiting for this run, so a failure is reported to it.
  output("fetched", "true");
  // ❗Said without quoting the answer, which names the program.
  if (!body) stop([`Ravn answered HTTP ${status} with a body that is not JSON.`]);
  const problems = jobProblems(body, jobId);
  if (problems.length) stop(problems);
  // Decides whether the file is sent or left on the run. Written only once it's one we know.
  output("delivery", body.job.delivery);
  return body;
}

async function main() {
  const jobId = (process.env.RAVN_JOB_ID ?? "").trim();
  if (!isJobId(jobId)) stop(["The job id is missing or isn't one. Copy it from the import's page in Ravn."]);

  const { job, config } = await fetchJob(jobId);
  const titles = config.titles === true;
  console.log(`Job ${job.id} (expires ${job.expiresAt})`);
  console.log(`Delivery: ${job.delivery}. ${DELIVERIES[job.delivery]}`);
  console.log(`Report titles: ${titles ? "included" : "not included"}`);
  console.log("This log shows counts only: no handles and no report ids.");
  console.log("");

  const missing = SECRETS.filter((s) => !process.env[s]);
  if (missing.length) {
    stop([
      `Missing secret: ${missing.join(", ")}.`,
      "H1_PROGRAM_API_NAME is your HackerOne API token's name, and H1_PROGRAM_API_TOKEN is its value.",
      "Set them as secrets in this repository, then run it again.",
    ]);
  }

  const handle = job.program.handle.trim();
  const visibility = process.env.RAVN_REPO_VISIBILITY;
  const reader = programReader({
    name: process.env.H1_PROGRAM_API_NAME,
    token: process.env.H1_PROGRAM_API_TOKEN,
    handle,
    called:
      visibility === "private"
        ? `the program "${handle}"`
        : `the program job ${job.id} asks for (it's named on the import's page in Ravn, not here, because this log ${visibility === "public" ? "is" : "may be"} public)`,
    privateLog: visibility === "private",
    log: console.log,
  });

  const program = await reader.program();
  console.log("Found the program at HackerOne. Its id was read from there.");

  // Checked as it goes too, so a program that can't fit stops early.
  let bytes = 0;
  const reports = await reader.reports(program, {
    onReport(report, count) {
      bytes += rowBytes(report, titles);
      const over = tooBig({ fileBytes: bytes, reports: count, titles, atLeast: true });
      if (over) stop(over);
    },
  });

  const text = exportText({ job, program, reports, titles, generatedAt: new Date().toISOString() });
  const sizes = sizesOf(text);
  const over = tooBig({ ...sizes, reports: reports.length, titles });
  if (over) stop(over);

  writeFileSync(FILE, text);
  const decided = reports.filter(isDecided).length;
  const reopened = reports.filter((r) => r.closedAt).length - decided;
  console.log("");
  console.log(`Exported ${reports.length} report(s) and ${decided} decision(s).`);
  if (reopened) {
    console.log(`${reopened} report(s) have a closed date but aren't closed. They're in the file, with no decision.`);
  }
  console.log(`${FILE}: ${mib(sizes.fileBytes)} of ${mib(LIMITS.fileBytes)}, sha256 ${createHash("sha256").update(text).digest("hex")}`);
}

main().catch((e) => {
  if (e instanceof ProgramReadError) stop([e.message, ...e.lines], e);
  // ❗A stack, not the values in it: an unexpected error's message could quote a row.
  stop([`Unexpected ${e?.name ?? "error"} in the export. Please report it to Ravn.`, ...(e?.stack ?? "").split("\n").filter((l) => /^\s+at /.test(l))]);
});
