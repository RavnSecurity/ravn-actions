/** The program export: what's in the file, what's in the log, and that a failure leaves nothing. */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { programReader } from "../scripts/lib/h1-program.mjs";
import { exportText, LIMITS, sizesOf, tooBig } from "../scripts/lib/program-export.mjs";
import { REPO, run, scratch } from "./helpers.mjs";
import { startH1Program, startRavn } from "./mocks.mjs";

const CAPTURED = JSON.parse(readFileSync(join(REPO, "test/fixtures/h1-program-reports.json"), "utf8")).body.data;
const rows = () => structuredClone(CAPTURED);
const JOB = "3f0c9a1e-0000-4000-8000-00000000abcd";
const TOKEN = "s3cr3t-program-token";

const answer = (over = {}) => ({
  job: {
    id: JOB,
    expiresAt: "2026-12-30T07:00:00.000Z",
    recipe: "hackerone-program-export",
    delivery: "LOOK_FIRST",
    program: { source: "hackerone", handle: "kestrel" },
    ...over.job,
  },
  config: over.config ?? {},
});

/** Every string the log must never hold. */
const PRIVATE = [
  ...new Set(
    CAPTURED.flatMap((r) => [
      r.id,
      r.attributes.title,
      r.attributes.vulnerability_information,
      r.relationships.reporter.data.id,
      r.relationships.reporter.data.attributes.username,
      r.relationships.reporter.data.attributes.name,
    ]),
  ),
  TOKEN,
  Buffer.from(`export-token:${TOKEN}`).toString("base64"),
];
const assertQuiet = (out, { program = true } = {}) => {
  for (const s of program ? [...PRIVATE, "kestrel", "12345"] : PRIVATE) assert.ok(!out.includes(s), `the log holds ${s}:\n${out}`);
};

/** One run of the script, the way a runner does it. */
async function runExport({ body = answer(), status = 200, h1 = {}, env = {} } = {}) {
  const ravn = await startRavn({ respond: () => ({ status, body }) });
  const hackerone = await startH1Program({ pages: [rows()], ...h1 });
  const cwd = scratch();
  const r = await run("export-program.mjs", {
    cwd,
    env: {
      RAVN_DEV_BASE_URL: ravn.origin,
      ACTIONS_ID_TOKEN_REQUEST_URL: ravn.oidcRequestUrl,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: "runtime-request-token",
      RAVN_H1_API: hackerone.api,
      RAVN_JOB_ID: JOB,
      RAVN_REPO_VISIBILITY: "public",
      H1_PROGRAM_API_NAME: "export-token",
      H1_PROGRAM_API_TOKEN: TOKEN,
      ...env,
    },
  });
  await Promise.all([ravn.close(), hackerone.close()]);
  const path = join(cwd, "program-export.json");
  const text = existsSync(path) ? readFileSync(path, "utf8") : null;
  return { ...r, cwd, text, file: text && JSON.parse(text), seen: ravn.seen, calls: hackerone.calls };
}

const assertNothingKept = (r) => {
  assert.equal(r.code, 1, r.out);
  assert.deepEqual(readdirSync(r.cwd), []);
  assert.match(r.stderr, /^::error::\S/);
  assertQuiet(r.out);
};

/** Every path in the file, with list positions dropped. */
function paths(value, at = "") {
  if (Array.isArray(value)) return [...new Set(value.flatMap((v) => paths(v, `${at}[]`)))];
  if (value === null || typeof value !== "object") return [at];
  return Object.entries(value).flatMap(([k, v]) => paths(v, at ? `${at}.${k}` : k));
}

const FIELDS = [
  "schema",
  "job_id",
  "delivery",
  "generated_at",
  "program.source",
  "program.id",
  "program.handle",
  "facts.report[].id",
  "facts.report[].reporter.id",
  "facts.report[].reporter.handle",
  "facts.report[].filed_at",
  "facts.report[].state",
  "facts.decision[].report_id",
  "facts.decision[].state",
  "facts.decision[].decided_at",
];

test("the file has exactly these fields, with titles off", async () => {
  for (const config of [{}, { titles: false }]) {
    const r = await runExport({ body: answer({ config }) });
    assert.equal(r.code, 0, r.out);
    assert.deepEqual(paths(r.file).sort(), [...FIELDS].sort());
    assert.ok(!r.text.includes("Placeholder"), "something else from the row got in");
    assertQuiet(r.out);
  }
});

test("the file has exactly those fields and the title, with titles on", async () => {
  const r = await runExport({ body: answer({ config: { titles: true } }) });
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(paths(r.file).sort(), [...FIELDS, "facts.report[].title"].sort());
  assert.deepEqual(r.file.facts.report.map((x) => x.title), CAPTURED.map((x) => x.attributes.title));
  assert.match(r.out, /Report titles: included/);
  assertQuiet(r.out);
});

test("the values are HackerOne's own, and only a closed report is a decision", async () => {
  const r = await runExport();
  const { facts, program, ...top } = r.file;
  assert.deepEqual(program, { source: "hackerone", id: "12345", handle: "kestrel" });
  assert.equal(top.schema, "ravn.program-export/v1");
  assert.equal(top.job_id, JOB);
  assert.equal(top.delivery, "LOOK_FIRST");
  assert.equal(new Date(top.generated_at).toISOString(), top.generated_at);
  assert.equal(r.text, JSON.stringify(r.file), "the file should be compact");

  assert.deepEqual(
    facts.report,
    CAPTURED.map((x) => ({
      id: x.id,
      reporter: { id: x.relationships.reporter.data.id, handle: x.relationships.reporter.data.attributes.username },
      filed_at: x.attributes.created_at,
      state: x.attributes.state,
    })),
  );
  assert.ok(!/closed date but/.test(r.out));
  const closed = CAPTURED.filter((x) => x.attributes.closed_at);
  assert.equal(closed.length, 1);
  assert.deepEqual(facts.decision, [
    { report_id: closed[0].id, state: "resolved", decided_at: closed[0].attributes.closed_at },
  ]);
  assert.match(r.out, /Exported 7 report\(s\) and 1 decision\(s\)/);
});

test("triaged isn't decided, a closed state with no date isn't either, and no reporter is null", async () => {
  const [a, b, c] = rows();
  a.attributes.state = "triaged";
  a.attributes.triaged_at = "2026-01-01T00:00:00.000Z";
  b.attributes.state = "informative";
  c.relationships.reporter = {};
  const r = await runExport({ h1: { pages: [[a, b, c]] } });
  assert.deepEqual(r.file.facts.decision.map((d) => d.report_id), [c.id]);
  assert.equal(r.file.facts.report[1].state, "informative");
  assert.equal(r.file.facts.report[2].reporter, null);
});

test("the job id goes in the header, with the run's own token", async () => {
  const { seen } = await runExport();
  assert.equal(seen.job, JOB);
  assert.equal(seen.method, "POST");
  assert.equal(seen.bearer, "Bearer header.payload.signature");
  assert.equal(seen.audience, "https://ravnsecurity.io");
  assert.equal(seen.bodyBytes, 0);
});

test("pages are followed by their links, and a repeated report is kept once, as last read", async () => {
  const all = rows();
  const again = structuredClone(all[2]);
  again.attributes.state = "duplicate";
  const r = await runExport({ h1: { pages: [all.slice(0, 3), [again, ...all.slice(3)]] } });
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(r.file.facts.report.map((x) => x.id), all.map((x) => x.id));
  assert.equal(r.file.facts.report[2].state, "duplicate");
  const listing = r.calls.filter((c) => c.path === "/v1/reports");
  assert.deepEqual(listing.map((c) => c.page), [1, 2, 1, 2], "read once, then checked once");
  for (const c of listing) {
    assert.equal(c.url.searchParams.get("filter[program][]"), "kestrel");
    assert.equal(c.url.searchParams.get("page[size]"), "100");
  }
});

test("a program with no reports is an empty export", async () => {
  const r = await runExport({ h1: { pages: [[]] } });
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(r.file.facts, { report: [], decision: [] });
});

test("the program's id comes from HackerOne, and its handle as HackerOne spells it", async () => {
  const r = await runExport({ body: answer({ job: { program: { source: "hackerone", handle: "KESTREL", id: "999" } } }) });
  assert.deepEqual(r.file.program, { source: "hackerone", id: "12345", handle: "kestrel" });
});

test("a token that can't read the program: named in a private log, pointed to in any other", async () => {
  const programs = [{ id: "777", type: "program", attributes: { handle: "some-other-program" } }];
  for (const visibility of ["public", "internal", ""]) {
    const r = await runExport({ h1: { programs }, env: { RAVN_REPO_VISIBILITY: visibility } });
    assertNothingKept(r);
    assert.match(r.out, new RegExp(`can't read the program job ${JOB} asks for`));
    assert.ok(!r.out.includes("some-other-program"));
  }
  const r = await runExport({ h1: { programs }, env: { RAVN_REPO_VISIBILITY: "private" } });
  assert.equal(r.code, 1);
  assert.match(r.out, /This token can't read the program "kestrel"/);
  assertQuiet(r.out, { program: false });
  assert.ok(!r.out.includes("some-other-program"));
});

// ── Failures at HackerOne. Each stops on page 2, after three reports.

const failing = (reply) => ({
  pages: [rows().slice(0, 3), rows().slice(3)],
  respond: (c) => (c.path === "/v1/reports" && c.page === 2 ? reply(c) : null),
});
const now = { "retry-after": "0" };
const FAILURES = [
  { status: 401, body: { errors: [{ title: "Unauthorized" }] }, words: "Unauthorized", says: [/refused the token \(HTTP 401\)/, /H1_PROGRAM_API_NAME is the API token's name/] },
  { status: 403, body: { errors: [{ status: 403, detail: "Not in this group" }] }, words: "Not in this group", says: [/refused access \(HTTP 403\)/, /Usually missing: read access/] },
  { status: 404, body: { errors: [{ title: "Not Found" }] }, words: "Not Found", says: [/found nothing \(HTTP 404\)/, /no such program/] },
  { status: 429, body: "Slow down", words: "Slow down", says: [/rate-limiting this run \(HTTP 429\)/, /Tried 4 times/, /Wait a while/] },
  { status: 503, body: "<html><title>Service Unavailable</title><p>x</p></html>", words: "Service Unavailable", says: [/server error \(HTTP 503\)/, /Tried 4 times/, /token isn't the problem/] },
];
const summaries = new Set();
const LEFT_OUT = /own message was left out, because this log may be public/;

for (const f of FAILURES) {
  test(`HackerOne answers ${f.status} partway: its own message, and no file`, async () => {
    const h1 = failing(() => ({ status: f.status, body: f.body, headers: now }));
    const [r, shown] = await Promise.all([runExport({ h1 }), runExport({ h1, env: { RAVN_REPO_VISIBILITY: "private" } })]);
    for (const run of [r, shown]) {
      assertNothingKept(run);
      for (const says of f.says) assert.match(run.out, says);
    }
    assert.ok(shown.out.includes(`HackerOne said: ${f.words}\n`), shown.out);
    assert.ok(!r.out.includes(f.words), r.out);
    assert.match(r.out, LEFT_OUT);
    assert.match(r.out, /while listing reports, page 2/);
    assert.match(r.out, /It had read 3 report\(s\)\. None were kept/);
    assert.match(r.out, /no file was kept/);
    const first = r.stderr.split("\n")[0];
    assert.ok(!summaries.has(first));
    summaries.add(first);
  });
}

/** The reader on its own, with no real waiting. */
async function readAll(h1, options = {}) {
  const hackerone = await startH1Program(h1);
  const waits = [];
  const lines = [];
  const reader = programReader({
    name: "export-token",
    token: TOKEN,
    handle: "kestrel",
    called: "the program",
    base: hackerone.api,
    sleep: async (ms) => waits.push(ms),
    log: (l) => lines.push(l),
    ...options,
  });
  try {
    return { reports: await reader.reports(await reader.program()), waits, lines, calls: hackerone.calls };
  } catch (error) {
    return { error, said: [error.message, ...(error.lines ?? [])].join("\n"), waits, lines, calls: hackerone.calls };
  } finally {
    await hackerone.close();
  }
}

test("a dropped connection is tried again, then reported with the reason", async () => {
  const r = await readAll(failing(() => "drop"));
  assert.match(r.said, /The connection to HackerOne failed \(.+\) while listing reports, page 2/);
  assert.match(r.said, /Tried 4 times/);
  assert.match(r.said, /It had read 3 report/);
  assert.deepEqual(r.waits, [1000, 4000, 15000]);
  assertQuiet(r.said);
});

test("a stumble that clears up costs nothing, and Retry-After is followed up to a minute", async () => {
  const replies = [{ status: 429, body: "", headers: { "retry-after": "7" } }, { status: 429, body: "", headers: { "retry-after": "3600" } }, "drop"];
  const r = await readAll(failing(() => replies.shift() ?? null));
  assert.equal(r.reports?.length, 7, r.said);
  assert.deepEqual(r.waits, [7000, 60000, 15000]);
});

test("a refusal isn't tried again", async () => {
  const r = await readAll(failing(() => ({ status: 403, body: {} })));
  assert.ok(!/message|said/.test(r.said), "there was no message to mention");
  assert.deepEqual(r.waits, []);
  assert.equal(r.calls.filter((c) => c.page === 2).length, 1);
});

test("an answer we can't read stops the run", async () => {
  const bad = (change) => {
    const [row] = rows();
    change(row);
    return () => ({ body: { data: [row], links: {} } });
  };
  const cases = [
    [() => ({ body: { links: {} } }), /without a list/],
    [() => ({ body: "<html>hi</html>" }), /isn't JSON/],
    [bad((x) => delete x.id), /no usable id, state or date/],
    [bad((x) => delete x.attributes.state), /no usable id, state or date/],
    [bad((x) => { x.attributes.created_at = null; x.attributes.submitted_at = null; }), /no usable id, state or date/],
    [bad((x) => { x.attributes.closed_at = "soon"; }), /no usable id, state or date/],
    [() => ({ body: { data: rows().slice(3) } }), /didn't say whether there are more pages/],
    [() => ({ body: { data: rows().slice(3), links: null } }), /didn't say whether there are more pages/],
    [() => ({ body: { data: rows().slice(3), links: [] } }), /didn't say whether there are more pages/],
  ];
  for (const [reply, says] of cases) {
    const r = await readAll(failing(reply));
    assert.match(r.said ?? "no error", says);
    assertQuiet(r.said);
  }
});

test("the token never follows a link off HackerOne's API, and a loop ends", async () => {
  const link = (next) => (c) => ({ body: { data: [], links: { next: next(c) } } });
  for (const next of [
    () => "https://elsewhere.example/v1/reports",
    (c) => `${c.origin}/v2/reports`,
    (c) => `${c.origin}/v1x/reports`,
    () => "not a url",
  ]) {
    assert.match((await readAll(failing(link(next)))).said, /doesn't lead back to its API/);
  }
  assert.match((await readAll(failing(link((c) => c.url.href)))).said, /repeats an earlier page/);
});

test("HackerOne's own words are shown only in a private log, whatever they hold", async () => {
  // None of these is in anything the run has read.
  const unseen = ["bram-otter closed it", "Placeholder: a title nobody has read", "report 77 is locked"];
  for (const detail of unseen) {
    const h1 = failing(() => ({ status: 403, body: { errors: [{ detail }] } }));
    for (const visibility of ["public", "internal", ""]) {
      const r = await runExport({ h1, env: { RAVN_REPO_VISIBILITY: visibility } });
      assertNothingKept(r);
      assert.ok(!r.out.includes(detail), r.out);
      assert.match(r.out, /refused access \(HTTP 403\) while listing reports, page 2/);
      assert.match(r.out, /Usually missing: read access/);
      assert.match(r.out, LEFT_OUT);
    }
    const r = await runExport({ h1, env: { RAVN_REPO_VISIBILITY: "private" } });
    assert.ok(r.out.includes(`HackerOne said: ${detail}`), r.out);
  }
});

test("a message holding the token is withheld in a private log too", async () => {
  for (const echoed of [TOKEN, TOKEN.replaceAll("-", "%2D")]) {
    const h1 = failing(() => ({ status: 403, body: { errors: [{ detail: `token ${echoed} refused` }] } }));
    const r = await runExport({ h1, env: { RAVN_REPO_VISIBILITY: "private" } });
    assertNothingKept(r);
    assert.ok(!r.out.includes(echoed));
    assert.match(r.out, /HackerOne said: \(message withheld/);
  }
});

// ── A listing that isn't whole.

/** A listing whose second reading differs: `second` answers any page of it. */
const changing = (first, second) => {
  let started = 0;
  return {
    pages: [first],
    respond: (c) => (c.path === "/v1/reports" && c.page === 1 && ++started > 1 ? { body: { data: second, links: {} } } : null),
  };
};

test("a report that leaves mid-run hides another, and the second reading stops it", async () => {
  // Page 1 is read, its first report leaves, and page 2 starts one row late.
  const all = rows();
  const left = all.slice(1);
  let page1 = 0;
  const r = await runExport({
    h1: {
      respond: (c) => {
        if (c.path !== "/v1/reports") return null;
        const from = c.page === 1 && page1++ === 0 ? all : left;
        const next = new URL(c.url);
        next.searchParams.set("page[number]", "2");
        return { body: { data: c.page === 1 ? from.slice(0, 3) : from.slice(3), links: c.page === 1 ? { next: next.href } : {} } };
      },
    },
  });
  assertNothingKept(r);
  assert.match(r.out, /reports changed while they were being read/);
  assert.match(r.out, /1 report\(s\) had appeared and 1 had gone/);
});

test("one appearing or going between the readings stops it; one filed since the start doesn't", async () => {
  const all = rows();
  assert.match((await readAll(changing(all.slice(1), all))).said, /1 report\(s\) had appeared and 0 had gone/);
  assert.match((await readAll(changing(all, all.slice(1)))).said, /0 report\(s\) had appeared and 1 had gone/);

  const late = structuredClone(all[0]);
  late.id = "2999999";
  late.attributes.created_at = new Date(Date.now() + 60_000).toISOString();
  assert.equal((await readAll(changing(all, [late, ...all]))).reports?.length, 7);
  assert.equal((await readAll(changing([late, ...all], all))).reports?.length, 8);
});

test("a page that has a next link but nothing new ends the run", async () => {
  const again = (data) => (c) => {
    const next = new URL(c.url);
    next.searchParams.set("page[number]", String(c.page + 1));
    return { body: { data, links: { next: next.href } } };
  };
  for (const data of [[], rows().slice(0, 3)]) {
    const r = await readAll(failing(again(data)));
    assert.match(r.said, /go on without anything new, while listing reports, page 2/);
    assert.equal(r.calls.filter((c) => c.path === "/v1/reports").length, 2);
  }
});

test("a report marked with another program says what kind of difference it is, with no id", async () => {
  const cases = [
    [(p) => { p.data.id = "98765"; }, /ids differ: the program lookup gave a number, and the report has a number\. The handles are the same\. The record types are the same/],
    [(p) => { p.data.id = "Z2lkOi8v"; p.data.type = "team"; }, /gave a number, and the report has text\. The handles are the same\. The record types are different/],
    [(p) => { p.data.id = "98765"; p.data.attributes.handle = "osprey"; }, /The handles are different/],
    [(p) => { p.data.id = "98765"; delete p.data.attributes; }, /gives no handle/],
    [(p) => delete p.data.id, /program has no id\. The handles are the same/],
    [(p) => delete p.data, /names no program at all/],
  ];
  for (const [change, says] of cases) {
    const [row] = rows();
    change(row.relationships.program);
    const r = await readAll({ pages: [[row]] });
    assert.match(r.said, /isn't marked as this program's/);
    assert.match(r.said, says);
    assertQuiet(r.said);
    for (const s of ["98765", "Z2lkOi8v", "osprey"]) assert.ok(!r.said.includes(s));
  }
});

test("a closed date on a report that's open again is no decision, and the log counts them", async () => {
  const at = "2026-01-02T00:00:00.000Z";
  const cases = [
    // state, main_state, decided
    ["triaged", "open", false],
    ["triaged", "closed", false],
    ["triaged", undefined, false],
    ["resolved", "open", false],
    ["something-new", undefined, false],
    ["something-new", "closed", true],
    ["resolved", undefined, true],
  ];
  const page = rows();
  cases.forEach(([state, main_state], i) => Object.assign(page[i].attributes, { state, main_state, closed_at: at }));
  const r = await runExport({ h1: { pages: [page] } });
  assert.equal(r.code, 0, r.out);
  assert.equal(r.file.facts.report.length, 7);
  assert.deepEqual(r.file.facts.decision.map((d) => d.report_id), page.filter((_, i) => cases[i][2]).map((x) => x.id));
  assert.match(r.out, /5 report\(s\) have a closed date but aren't closed/);
  assertQuiet(r.out);
});

// ── The job.

test("a job this workflow can't run stops before HackerOne is asked anything", async () => {
  const cases = [
    [{ job: { delivery: "DIRECT" } }, /sent straight to Ravn\. This version of the workflow can't do that yet/],
    [{ job: { delivery: "LATER" } }, /delivery is "LATER"/],
    [{ job: { recipe: "reporter-profile" } }, /The job is for "reporter-profile"/],
    [{ job: { id: "another" } }, /different job/],
    [{ job: { program: { source: "github", handle: "kestrel" } } }, /source is "github"/],
    [{ job: { program: { source: "hackerone", handle: " " } } }, /names no program/],
    [{ config: { titles: "yes" } }, /config\.titles isn't true or false/],
    [{ config: { titles: true, since: "2026" } }, /settings this version doesn't know: "since"/],
  ];
  for (const [over, says] of cases) {
    const r = await runExport({ body: answer(over) });
    assertNothingKept(r);
    assert.match(r.out, says);
    assert.equal(r.calls.length, 0);
  }
  const notJson = await runExport({ body: "kestrel, but not JSON" });
  assertNothingKept(notJson);
  assert.match(notJson.out, /Ravn answered HTTP 200 with a body that is not JSON/);
});

test("Ravn's refusal is printed with its code, sentence and link", async () => {
  const r = await runExport({
    status: 404,
    body: { code: "no-binding", message: "No import with that id is open to acme/exports.", help: "https://docs.example/no-binding" },
  });
  assertNothingKept(r);
  assert.match(r.out, /no-binding \(HTTP 404\)/);
  assert.match(r.out, /No import with that id is open to acme\/exports/);
  assert.match(r.out, /https:\/\/docs\.example\/no-binding/);
  assert.match(r.out, /Check the job id/);
  assert.equal(r.calls.length, 0);
});

test("a missing secret or job id is named before HackerOne is asked anything", async () => {
  for (const name of ["H1_PROGRAM_API_NAME", "H1_PROGRAM_API_TOKEN"]) {
    const r = await runExport({ env: { [name]: "" } });
    assertNothingKept(r);
    assert.match(r.out, new RegExp(`Missing secret: ${name}\\.`));
    assert.equal(r.calls.length, 0);
  }
  for (const id of ["", "a b", "x\r\ny"]) {
    const r = await runExport({ env: { RAVN_JOB_ID: id } });
    assertNothingKept(r);
    assert.match(r.out, /job id is missing/);
    assert.equal(r.seen.job, null);
  }
});

// ── Size.

test("an export over the limit stops early, naming the size, the limit and titles", async () => {
  const [row] = rows();
  const page = Array.from({ length: 100 }, (_, i) => {
    const r = structuredClone(row);
    r.id = String(5_000_000 + i);
    r.attributes.title = "x".repeat(70_000);
    return r;
  });
  const h1 = { pages: [page, page] };
  const r = await runExport({ body: answer({ config: { titles: true } }), h1 });
  assertNothingKept(r);
  assert.match(r.out, /file is too big: at least 6\.\d\d MiB with \d+ report\(s\)\. The limit is 6\.00 MiB/);
  assert.match(r.out, /titles off/);
  assert.equal(r.calls.filter((c) => c.path === "/v1/reports").length, 1);
  assert.equal((await runExport({ h1 })).code, 0, "the same program fits with titles off");
});

test("the bundle has a limit of its own, measured before signing", () => {
  const report = { id: "1", reporter: null, filedAt: "x", state: "new", closedAt: null, title: '"'.repeat(1000) };
  const text = exportText({
    job: { id: "j", delivery: "LOOK_FIRST" },
    program: { id: "1", handle: "k" },
    reports: Array.from({ length: 2500 }, () => report),
    titles: true,
    generatedAt: "x",
  });
  const sizes = sizesOf(text);
  assert.ok(sizes.fileBytes < LIMITS.fileBytes && sizes.bundleBytes > LIMITS.bundleBytes);
  assert.match(tooBig({ ...sizes, reports: 2500, titles: true })[0], /signed bundle is too big: .* The limit is 8\.00 MiB/);
  assert.equal(tooBig({ fileBytes: LIMITS.fileBytes, bundleBytes: LIMITS.bundleBytes, reports: 1, titles: false }), null);
});

// ── The bundle.

const signature = (sha256, over = {}) => ({
  mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
  dsseEnvelope: {
    payloadType: "application/vnd.in-toto+json",
    payload: Buffer.from(JSON.stringify({ subject: [{ name: "program-export.json", digest: { sha256 } }] })).toString("base64"),
    signatures: [{ sig: "c2ln" }],
    ...over,
  },
});

test("the bundle holds the file's exact bytes and its signature", async () => {
  const { cwd, text } = await runExport();
  const attestation = signature(createHash("sha256").update(text).digest("hex"));
  writeFileSync(join(cwd, "signature.json"), JSON.stringify(attestation));
  const r = await run("bundle-program.mjs", { cwd, args: ["signature.json"] });
  assert.equal(r.code, 0, r.out);
  const bundle = JSON.parse(readFileSync(join(cwd, "ravn-program-bundle.json"), "utf8"));
  assert.deepEqual(bundle, { schema: "ravn.profile-bundle/v0", digest: text, attestation });
  assertQuiet(r.out);
});

test("a signature for anything else leaves no file at all", async () => {
  for (const attestation of [signature("0".repeat(64)), signature("0", { payloadType: "text/plain" }), {}]) {
    const { cwd } = await runExport();
    writeFileSync(join(cwd, "signature.json"), JSON.stringify(attestation));
    const r = await run("bundle-program.mjs", { cwd, args: ["signature.json"] });
    assert.equal(r.code, 1);
    assert.deepEqual(readdirSync(cwd), ["signature.json"]);
    assertQuiet(r.out);
  }
});
