#!/usr/bin/env node
/**
 * Send the signed file straight to Ravn, for a job whose delivery is DIRECT.
 *
 * ❗It never changes how a job is delivered. If Ravn doesn't take the file, the run
 * fails and says why. The file isn't left on the run instead.
 *
 * Usage: node scripts/deliver-program.mjs
 *   RAVN_JOB_ID, RAVN_REPO_VISIBILITY, RAVN_BASE_URL, RAVN_DEV_BASE_URL,
 *   ACTIONS_ID_TOKEN_REQUEST_*   as in export-program.mjs
 */

import { readFileSync } from "node:fs";
import { resolveBaseUrl } from "./lib/base-url.mjs";
import { describeRefusal } from "./lib/collection.mjs";
import { noteFailure } from "./lib/failure-note.mjs";
import { BUNDLE, EXPORT_REFUSALS, FILE, namesARow } from "./lib/program-export.mjs";
import { die } from "./lib/ravn-config.mjs";
import { sendToRavn } from "./lib/ravn-send.mjs";

/** D17 says when to send again, not how often. These add up to under four minutes. */
const WAITS_MS = [2_000, 10_000, 30_000, 60_000, 120_000];
const MAX_WAIT_MS = 5 * 60_000;
const TIMEOUT_MS = 120_000;

const isDate = (v) => typeof v === "string" && !Number.isNaN(Date.parse(v));

/** `lines` are for the log, and `report` for Ravn. */
function stop(lines, { status, lost, report = lines } = {}) {
  const text = (said) => [
    ...said,
    lost && "Ravn may have the file all the same. The import's page in Ravn shows whether it does.",
  ]
    .filter(Boolean)
    .join("\n");
  noteFailure({ status, log: text(lines), report: text(report) });
  die(`${text(lines)}\n\nThe delivery failed, and no file was kept on this run. Running it again is safe.`);
}

/**
 * Ravn's own sentence, with its `reason` when there is one: `full` for the report, and
 * `log` for a log that may be public, which can't have one that names a row.
 */
function sentences({ message, reason }) {
  const full = [message, reason && `Reason: ${reason}.`].filter((s) => typeof s === "string").join(" ").replace(/\s+/g, " ").trim();
  if (process.env.RAVN_REPO_VISIBILITY !== "private" && namesARow(full, JSON.parse(readFileSync(FILE, "utf8")))) {
    return { full, log: "Ravn's message was left out, because it names a report or a reporter and this log may be public." };
  }
  return { full, log: full };
}

async function main() {
  const sent = await sendToRavn(`${resolveBaseUrl()}/attestations/deliver`, {
    jobId: process.env.RAVN_JOB_ID.trim(),
    // ❗The bytes on disk, with nothing around them.
    body: readFileSync(BUNDLE),
    waits: WAITS_MS,
    timeoutMs: TIMEOUT_MS,
    maxWaitMs: MAX_WAIT_MS,
  });
  const { status, body, lost } = sent;
  const { receipt } = body ?? {};

  if (status === 200 && body?.ok === true && receipt?.status === "ADDED") {
    console.log("Ravn has the file. It was added already, so there's nothing left to review.");
    return;
  }
  if (status === 200 && body?.ok === true && receipt?.status === "HELD" && isDate(receipt.expiresAt)) {
    console.log("Ravn has the file. It's waiting for review on the import's page, and nothing in it counts until somebody adds it.");
    console.log(`If nobody decides, it's deleted on ${new Date(receipt.expiresAt).toISOString()}.`);
    console.log("No file is left on this run.");
    return;
  }

  const tried = [
    sent.tries > 1 && `Tried ${sent.tries} times.`,
    sent.tooLong && `Ravn asked for a wait of ${sent.tooLong}, which is longer than this run waits. Run it again after that.`,
  ];
  if (status === 0) stop([sent.why, ...tried], { lost });
  if (status === 200) stop(["Ravn answered HTTP 200 without a receipt this version can read."], { status, lost: true });
  if (!body?.code) stop([`Ravn answered HTTP ${status} without saying why.`, ...tried], { status, lost });
  const refusal = (message) => [
    describeRefusal({
      what: "the file",
      status,
      code: body.code,
      message,
      link: body.help,
      support: body.support,
      guidance: EXPORT_REFUSALS,
      portal: "https://apps.ravnsecurity.io",
    }),
    ...tried,
  ];
  const { log, full } = sentences(body);
  stop(refusal(log), { status, lost, report: refusal(full) });
}

// ❗A stack, not the message: an unexpected error could quote the file.
main().catch((e) =>
  stop([`Unexpected ${e?.name ?? "error"} in the delivery. Please report it to Ravn.`, ...(e?.stack ?? "").split("\n").filter((l) => /^\s+at /.test(l))]),
);
