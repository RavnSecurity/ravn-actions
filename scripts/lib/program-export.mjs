/**
 * `ravn.program-export/v1`: the job that asks for one, and the file itself.
 *
 * ❗The file is built field by field, never by copying a source row and removing
 * what we don't want. A field HackerOne adds tomorrow can't get in.
 */

import { REFUSALS } from "./collection.mjs";

export const RECIPE = "hackerone-program-export";
export const SCHEMA = "ravn.program-export/v1";
export const FILE = "program-export.json";
export const BUNDLE = "ravn-program-bundle.json";
export const SECRETS = ["H1_PROGRAM_API_NAME", "H1_PROGRAM_API_TOKEN"];

const MiB = 1024 * 1024;
/** Ravn's limits for this recipe. Over either one, it refuses the file. */
export const LIMITS = { fileBytes: 6 * MiB, bundleBytes: 8 * MiB };
/** Room for the signature, which is about 10 KiB, when sizing a bundle before signing. */
const SIGNATURE_ROOM = 64 * 1024;

export const mib = (bytes) => `${(bytes / MiB).toFixed(2)} MiB`;

/** What a refusal means for this recipe, where a reporter's words would mislead. */
export const EXPORT_REFUSALS = {
  ...REFUSALS,
  "event-not-dispatch": "An export has to be started by hand, with `workflow_dispatch`. Any other trigger is refused.",
  "no-binding": "Check the job id, or start a new import in Ravn and run it from this repository.",
  "repo-mismatch": "This job was fetched first from another repository. Start a new import in Ravn for this one.",
  "job-locked": "This import was already added. Start a new one in Ravn and run that.",
  "job-expired": "This job has expired. Start a new import in Ravn and run that.",
};

/** The ways a job can ask for its file, and what the log says about each. */
export const DELIVERIES = {
  LOOK_FIRST: "The signed file stays on this run for you to download.",
  DIRECT: "The signed file is sent to Ravn, and none is left on this run.",
};

/** A job id is sent as a header, so it has to look like an id. */
export const isJobId = (v) => typeof v === "string" && /^[A-Za-z0-9_-]{1,100}$/.test(v);

const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const quoted = (v) => (typeof v === "string" ? JSON.stringify(v.slice(0, 80)) : "nothing");

/**
 * Why this recipe can't run the job it was given, or an empty list.
 *
 * ❗Never quotes the program's handle: the answer goes in the run log.
 */
export function jobProblems(body, jobId) {
  if (!isObj(body) || !isObj(body.job)) return ["Ravn's answer has no job in it."];
  const { job, config } = body;
  if (job.recipe !== RECIPE) return [`The job is for ${quoted(job.recipe)}. This workflow only runs ${quoted(RECIPE)}.`];

  const problems = [];
  if (job.id !== jobId) problems.push("Ravn answered with a different job from the one asked for.");
  if (!Object.hasOwn(DELIVERIES, job.delivery)) problems.push(`The job's delivery is ${quoted(job.delivery)}, which this version doesn't know.`);
  if (job.program?.source !== "hackerone") problems.push(`The program's source is ${quoted(job.program?.source)}, not "hackerone".`);
  if (typeof job.program?.handle !== "string" || !job.program.handle.trim()) problems.push("The job names no program.");
  if (!isObj(config)) problems.push("The job has no config.");
  else {
    // A setting we don't know could be one that narrows the export, so it isn't ignored.
    const unknown = Object.keys(config).filter((k) => k !== "titles");
    if (unknown.length) problems.push(`The config has settings this version doesn't know: ${unknown.map(quoted).join(", ")}.`);
    if (config.titles !== undefined && typeof config.titles !== "boolean") problems.push("config.titles isn't true or false.");
  }
  return problems;
}

const reportRow = (r, titles) => ({
  id: r.id,
  reporter: r.reporter && { id: r.reporter.id, handle: r.reporter.handle },
  filed_at: r.filedAt,
  // HackerOne's own word. What it means is decided on Ravn's side.
  state: r.state,
  ...(titles ? { title: r.title } : {}),
});

const OPEN_STATES = new Set(["new", "pending-program-review", "triaged", "needs-more-info", "retesting", "pre-submission"]);
const CLOSED_STATES = new Set(["resolved", "informative", "duplicate", "not-applicable", "spam"]);

/**
 * Whether a report was decided: it has a closed date, and it's closed now.
 *
 * ❗The date alone isn't enough, because a reopened report can keep it. `main_state` is
 * HackerOne's own open or closed. Without it, only a state we know to be closed counts.
 */
export const isDecided = (r) =>
  Boolean(r.closedAt) &&
  !OPEN_STATES.has(r.state) &&
  (r.mainState ? r.mainState === "closed" : CLOSED_STATES.has(r.state));

const decisionRow = (r) => (isDecided(r) ? { report_id: r.id, state: r.state, decided_at: r.closedAt } : null);

/** Whether some text names a report, its title or a reporter that's in the file. An id or a handle counts as a whole word. */
export function namesARow(text, { facts }) {
  const words = new Set(text.toLowerCase().split(/[^\p{L}\p{N}_.-]+/u).flatMap((w) => [w, w.replace(/^[.-]+|[.-]+$/g, "")]));
  return facts.report.some((r) => (r.title && text.includes(r.title)) || [r.id, r.reporter?.id, r.reporter?.handle].some((v) => v && words.has(v.toLowerCase())));
}

/** What one report adds to the file, at least. */
export const rowBytes = (r, titles) =>
  [reportRow(r, titles), decisionRow(r)]
    .filter(Boolean)
    .reduce((n, row) => n + Buffer.byteLength(JSON.stringify(row)), 0);

/** The file's exact text, compact. */
export function exportText({ job, program, reports, titles, generatedAt }) {
  return JSON.stringify({
    schema: SCHEMA,
    job_id: job.id,
    delivery: job.delivery,
    generated_at: generatedAt,
    program: { source: "hackerone", id: program.id, handle: program.handle },
    facts: {
      report: reports.map((r) => reportRow(r, titles)),
      decision: reports.map(decisionRow).filter(Boolean),
    },
  });
}

/**
 * The file stapled to its signature, in the envelope Ravn already reads.
 * `digest` is the file's exact text, because that is what was signed.
 */
export const bundleText = (text, attestation) =>
  JSON.stringify({ schema: "ravn.profile-bundle/v0", digest: text, attestation });

/** Lines saying the export is over a limit, or null. */
export function tooBig({ fileBytes, bundleBytes = 0, reports, titles, atLeast = false }) {
  const over = [
    fileBytes > LIMITS.fileBytes && ["file", fileBytes, LIMITS.fileBytes],
    bundleBytes > LIMITS.bundleBytes && ["signed bundle", bundleBytes, LIMITS.bundleBytes],
  ].find(Boolean);
  if (!over) return null;
  const [what, size, limit] = over;
  return [
    `The ${what} is too big: ${atLeast ? "at least " : ""}${mib(size)} with ${reports} report(s). The limit is ${mib(limit)}.`,
    titles
      ? "Titles are on. Start a new import in Ravn with titles off, which makes the file smaller."
      : "Titles are already off, so this program doesn't fit in one export. Please tell Ravn.",
  ];
}

/** Both sizes, before anything is signed. */
export const sizesOf = (text) => ({
  fileBytes: Buffer.byteLength(text),
  bundleBytes: Buffer.byteLength(bundleText(text, null)) + SIGNATURE_ROOM,
});
