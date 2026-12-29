/**
 * export-program.yml from the export to the end, as shipped: the steps, their conditions and
 * their scripts are read out of the workflow and run in order, against mocks of HackerOne and
 * of Ravn (ADR security-005 D17). Only the signing tools are stubs.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { sendToRavn } from "../scripts/lib/ravn-send.mjs";
import { namesARow } from "../scripts/lib/program-export.mjs";
import { REPO, scratch } from "./helpers.mjs";
import { startH1Program, startRavn } from "./mocks.mjs";

const SOURCE = readFileSync(join(REPO, ".github/workflows/export-program.yml"), "utf8");
const CAPTURED = JSON.parse(readFileSync(join(REPO, "test/fixtures/h1-program-reports.json"), "utf8")).body.data;
const JOB = "3f0c9a1e-0000-4000-8000-00000000abcd";
const H1_TOKEN = "s3cr3t-program-token";
const REQUEST_TOKEN = "runtime-request-token";
const FILES = ["program-export.json", "ravn-program-bundle.json"];
const HANDLE = CAPTURED[0].relationships.reporter.data.attributes.username;

/** Each step after setup: its name, id, `if`, `env` and script. */
const STEPS = SOURCE.split(/^ {6}- name: /m).slice(1).map((s) => {
  const key = (k) => s.match(new RegExp(`^ {8}${k}: (.*)$`, "m"))?.[1];
  const env = s.match(/^ {8}env:\n((?: {10}.*\n)+)/m)?.[1] ?? "";
  const block = s.match(/^ {8}run: \|\n((?:(?: {10}.*)?\n)+)/m)?.[1];
  return {
    name: s.split("\n")[0],
    id: key("id"),
    if: key("if")?.replace(/^\$\{\{ | \}\}$/g, "") ?? "true",
    uses: key("uses"),
    env: [...env.matchAll(/^ {10}(\w+): (.*)$/gm)].map((m) => [m[1], m[2]]),
    run: block?.replace(/^ {10}/gm, "") ?? key("run"),
  };
});
const RUNNABLE = STEPS.slice(STEPS.findIndex((s) => s.id === "export"));

const STATEMENT = `{"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"'"$payload"'","signatures":[{"sig":"c2ln"}]}}`;
const COSIGN = `#!/usr/bin/env bash
if [ -n "$COSIGN_SAYS" ]; then printf '%s\\n' "$COSIGN_SAYS" >&2; exit 1; fi
sha=$(sha256sum program-export.json | cut -d' ' -f1)
payload=$(printf '{"subject":[{"digest":{"sha256":"%s"}}]}' "$sha" | base64 | tr -d '\\n')
while [ $# -gt 0 ]; do [ "$1" = --bundle ] && printf '%s' '${STATEMENT}' > "$2"; shift; done
`;

/**
 * One job. `cancelAt` cancels it as that step starts. `upload` is what upload-artifact
 * does. The answer has what each step did, the log, and what's left.
 */
async function runJob({ delivery = "DIRECT", visibility = "public", h1 = {}, config, ravn: answers = {}, cosignSays = "", upload = "success", cancelAt } = {}) {
  const job = { id: JOB, expiresAt: "2026-12-30T07:00:00.000Z", recipe: "hackerone-program-export", delivery, program: { source: "hackerone", handle: "kestrel" } };
  const ravn = await startRavn({ respond: () => config ?? { status: 200, body: { job, config: {} } }, ...answers });
  const hackerone = await startH1Program({ pages: [structuredClone(CAPTURED)], ...h1 });
  const cwd = scratch();
  const [bin, temp] = ["bin", "temp"].map((d) => join(cwd, d));
  mkdirSync(bin);
  mkdirSync(temp);
  symlinkSync(REPO, join(cwd, ".ravn-actions"));
  writeFileSync(join(cwd, "cosign-stub"), COSIGN);
  writeFileSync(join(bin, "curl"), `#!/usr/bin/env bash\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && cp "${cwd}/cosign-stub" "$2"; shift; done\n`, { mode: 0o755 });

  const steps = {};
  const artifacts = [];
  let state = "success";
  let log = "";
  const values = {
    "inputs.ravn-base-url": "https://apps.ravnsecurity.io/api/reputation",
    "inputs.job-id": JOB,
    "secrets.H1_PROGRAM_API_NAME": "export-token",
    "secrets.H1_PROGRAM_API_TOKEN": H1_TOKEN,
    "github.event.repository.visibility": visibility,
    "steps.pin.outputs.sha": "a".repeat(40),
  };
  const filled = (v) =>
    v.replace(/\$\{\{ (.+?) \}\}/g, (_, e) => {
      if (e === "toJSON(steps)") return JSON.stringify(steps);
      assert.ok(e in values, `nothing stands in for ${e}`);
      return values[e];
    });
  /** GitHub's rule: a condition with no status function also needs success. */
  const wanted = (cond) => {
    const js = cond
      .replace(/steps\.(\w+)\.outputs\.(\w+)/g, '(steps["$1"]?.outputs["$2"] ?? "")')
      .replaceAll("==", "===");
    const own = /\b(always|failure|cancelled|success)\(\)/.test(cond);
    const is = (s) => () => state === s;
    const said = new Function("steps", "always", "failure", "cancelled", "success", `return ${js}`)(
      steps, () => true, is("failure"), is("cancelled"), is("success"));
    return said && (own || state === "success");
  };

  for (const s of RUNNABLE) {
    const record = { outputs: {}, outcome: "skipped" };
    if (cancelAt && s.id === cancelAt && state === "success") {
      state = "cancelled";
      record.outcome = "cancelled";
    } else if (wanted(s.if)) {
      if (s.uses) {
        assert.match(s.uses, /^actions\/upload-artifact@/);
        record.outcome = upload;
        if (upload === "success") artifacts.push(...FILES.filter((f) => existsSync(join(cwd, f))));
      } else {
        const output = join(temp, "output");
        writeFileSync(output, "");
        const env = {
          PATH: `${bin}:${process.env.PATH}`,
          RUNNER_TEMP: temp,
          GITHUB_OUTPUT: output,
          GITHUB_SERVER_URL: "https://github.com",
          GITHUB_REPOSITORY: "acme/exports",
          GITHUB_REF: "refs/heads/main",
          GITHUB_SHA: "1".repeat(40),
          GITHUB_WORKFLOW_REF: "acme/exports/.github/workflows/run.yml@refs/heads/main",
          GITHUB_RUN_ID: "42",
          GITHUB_RUN_ATTEMPT: "1",
          ACTIONS_ID_TOKEN_REQUEST_URL: ravn.oidcRequestUrl,
          ACTIONS_ID_TOKEN_REQUEST_TOKEN: REQUEST_TOKEN,
          RAVN_DEV_BASE_URL: ravn.origin,
          RAVN_H1_API: hackerone.api,
          COSIGN_SAYS: cosignSays,
          ...Object.fromEntries(s.env.map(([k, v]) => [k, filled(v)])),
        };
        if (env.COSIGN_SHA256) env.COSIGN_SHA256 = createHash("sha256").update(COSIGN).digest("hex");
        const { code, out } = await bash(s.run, { cwd, env });
        log += out;
        record.outcome = code === 0 ? "success" : "failure";
        for (const l of readFileSync(output, "utf8").split("\n").filter(Boolean)) {
          const at = l.indexOf("=");
          record.outputs[l.slice(0, at)] = l.slice(at + 1);
        }
      }
      if (record.outcome === "failure" && state === "success") state = "failure";
    }
    if (s.id) steps[s.id] = record;
    else steps[`(${s.name})`] = record;
  }
  await Promise.all([ravn.close(), hackerone.close()]);
  // The runner takes `::add-mask::` lines for itself. They never reach the log.
  log = log.split("\n").filter((l) => !l.startsWith("::add-mask::")).join("\n");
  return {
    state,
    log,
    artifacts,
    did: Object.fromEntries(Object.entries(steps).map(([k, v]) => [k, v.outcome])),
    left: [...FILES.map((f) => join(cwd, f)), join(temp, "signature.json")].filter((f) => existsSync(f)),
    held: [...ravn.held.values()],
    deliveries: ravn.deliveries,
    reports: ravn.reports.map((r) => ({ ...r, body: JSON.parse(r.text) })),
    tokens: ["header.payload.signature", H1_TOKEN, REQUEST_TOKEN, Buffer.from(`export-token:${H1_TOKEN}`).toString("base64")],
  };
}

const bash = (script, { cwd, env }) =>
  new Promise((done) => {
    const child = spawn("bash", ["--noprofile", "--norc", "-eo", "pipefail", "-c", script], { cwd, env });
    let out = "";
    for (const s of [child.stdout, child.stderr]) s.on("data", (d) => (out += d));
    child.on("close", (code) => done({ code, out }));
  });

/** No token, reporter, report id or title in the log, and no token in a failure report. */
function assertQuiet(r) {
  const rows = CAPTURED.flatMap((x) => {
    const { id, attributes } = x.relationships.reporter.data;
    return [x.id, x.attributes.title, id, attributes.username, attributes.name];
  });
  for (const s of [...rows, ...r.tokens]) assert.ok(!r.log.includes(s), `"${s}" is in:\n${r.log}`);
  for (const { text } of r.reports) for (const s of r.tokens) assert.ok(!text.includes(s), `"${s}" is in:\n${text}`);
}

const FULL_REASON = "The full reason is on the import's page in Ravn.";

/** A DIRECT run that failed: nothing left anywhere, and Ravn told once. */
function assertFailedDirect(r) {
  assert.equal(r.state, "failure", r.log);
  assert.deepEqual([r.artifacts, r.left, r.did.upload], [[], [], "skipped"]);
  assert.equal(r.reports.length, 1);
  assertQuiet(r);
}

const refusal = (status, code, over = {}) => ({
  status,
  body: { ok: false, code, message: `Ravn's sentence about ${code}.`, help: `https://docs.example/refusals#${code}`, ...over },
});
const soon = (answer) => ({ ...answer, headers: { "retry-after": "0" } });

// ── Sent straight to Ravn.

test("DIRECT: the bundle is sent as it was written, with a new token, and nothing is left", async () => {
  const r = await runJob();
  assert.equal(r.state, "success", r.log);
  assert.equal(r.deliveries.length, 1);
  const [d] = r.deliveries;
  assert.deepEqual([d.method, d.job, d.fresh], ["POST", JOB, true]);
  const bundle = JSON.parse(d.text);
  assert.deepEqual(Object.keys(bundle), ["schema", "digest", "attestation"]);
  assert.equal(JSON.parse(bundle.digest).delivery, "DIRECT");
  assert.deepEqual([r.artifacts, r.left, r.reports, r.did.upload], [[], [], [], "skipped"]);
  assert.match(r.log, /Delivery: DIRECT\. The signed file is sent to Ravn/);
  assert.match(r.log, /Ravn has the file\. It's waiting for review/);
  assert.match(r.log, /If nobody decides, it's deleted on 2027-01-28T10:00:00\.000Z/);
  assertQuiet(r);
});

test("DIRECT: a connection lost after the file was kept is sent again, and is one delivery", async () => {
  const r = await runJob({ ravn: { deliver: ["drop-after"] } });
  assert.equal(r.state, "success", r.log);
  assert.equal(r.deliveries.length, 2);
  assert.equal(r.deliveries[0].text, r.deliveries[1].text);
  assert.ok(r.deliveries.every((d) => d.fresh), "each try has a token of its own");
  assert.equal(r.held.length, 1);
  assert.match(r.log, /The connection to Ravn failed \(.+\)\. Sending it again in 2 second/);
  assert.match(r.log, /waiting for review/);
  assert.deepEqual([r.artifacts, r.left, r.reports], [[], [], []]);
  assertQuiet(r);
});

test("DIRECT: 429, 500 and 503 are sent again, and a file already added says so", async () => {
  const added = { body: { ok: true, receipt: { id: "receipt-1", status: "ADDED", sha256: "x", receivedAt: "x", expiresAt: null } } };
  const r = await runJob({ ravn: { deliver: [soon(refusal(429, "rate-limited")), soon(refusal(500, "not-kept")), soon(refusal(503, "busy")), added] } });
  assert.equal(r.state, "success", r.log);
  assert.equal(r.deliveries.length, 4);
  assert.match(r.log, /Ravn answered HTTP 503 \(busy\)\. Sending it again in 0/);
  assert.match(r.log, /It was added already/);
  assertQuiet(r);
});

const FINAL = [
  [401, "invalid-token", { reason: "expired" }],
  [403, "collector-not-approved", { reason: "unknown-commit" }],
  [404, "no-binding"],
  [409, "delivery-mismatch"],
  [413, "bundle-too-large"],
  [422, "job-mismatch"],
];
for (const [status, code, over] of FINAL) {
  test(`DIRECT: ${status} ${code} is final, printed in full, and reported`, async () => {
    const r = await runJob({ ravn: { deliver: [refusal(status, code, over)] } });
    assertFailedDirect(r);
    assert.equal(r.deliveries.length, 1);
    for (const text of [r.log, r.reports[0].body.message]) {
      assert.ok(text.includes(`Ravn refused the file: ${code} (HTTP ${status})`), text);
      assert.ok(text.includes(`Ravn's sentence about ${code}.`));
      assert.ok(text.includes(`https://docs.example/refusals#${code}`));
      if (over) assert.ok(text.includes(`Reason: ${over.reason}.`));
    }
    assert.ok(!r.log.includes(FULL_REASON), "the log has it all already");
    assert.match(r.log, /^::error::Ravn refused the file/m);
    assert.match(r.log, /no file was kept on this run/);
    assert.deepEqual([r.reports[0].body.step, r.reports[0].body.status], ["Send the file to Ravn", String(status)]);
    assert.deepEqual([r.reports[0].job, r.reports[0].fresh], [JOB, true]);
  });
}

test("DIRECT: any other answer is a failure too, and isn't sent again", async () => {
  const cases = [
    [{ status: 502, body: "<html>Bad gateway</html>" }, /answered HTTP 502 without saying why/],
    [{ status: 307, body: "", headers: { location: "https://elsewhere.example/" } }, /answered HTTP 307 without saying why/],
    [{ body: { ok: true } }, /HTTP 200 without a receipt this version can read\.\nRavn may have the file/],
    [{ body: "<html>hello</html>" }, /HTTP 200 without a receipt/],
    [{ ...refusal(503, "busy"), headers: { "retry-after": "3600" } }, /Ravn asked for a wait of 3600 second\(s\)/],
  ];
  const runs = await Promise.all(cases.map(([answer]) => runJob({ ravn: { deliver: [answer] } })));
  runs.forEach((r, i) => {
    assertFailedDirect(r);
    assert.equal(r.deliveries.length, 1);
    assert.match(r.log, cases[i][1]);
  });
});

test("DIRECT: a refusal that names a row is in the report, and not in a log that may be public", async () => {
  const messages = [`Report ${CAPTURED[1].id} has no state.`, `Two rows are by @${HANDLE}.`];
  for (const message of messages) {
    const deliver = () => [refusal(422, "bad-row", { message })];
    const [r, shown] = await Promise.all([runJob({ ravn: { deliver: deliver() } }), runJob({ visibility: "private", ravn: { deliver: deliver() } })]);
    assertFailedDirect(r);
    assert.match(r.log, /bad-row \(HTTP 422\)\n\s+Ravn's message was left out/);
    assert.ok(!r.log.includes(message));
    assert.ok(r.reports[0].body.message.includes(message));
    assert.ok(r.log.includes(FULL_REASON));
    assert.ok(shown.log.includes(message));
    assert.ok(!shown.log.includes(FULL_REASON));
    assert.ok(shown.reports[0].body.message.includes(message));
    assert.deepEqual([shown.artifacts, shown.left], [[], []]);
  }
});

test("a row is named by whole words only", () => {
  const file = { facts: { report: [{ id: "12", reporter: { id: "7", handle: "Ann-B" }, title: "Open door" }, { id: "13", reporter: null }] } };
  for (const s of ["see 12.", "by @ann-b", "#13", "user 7", 'titled "Open door"']) assert.ok(namesARow(s, file), s);
  for (const s of ["see 123", "HTTP 422", "ann", "open the door", ""]) assert.ok(!namesARow(s, file), s);
});

/** The sender on its own, with no real waiting. */
async function send(deliver, options = {}) {
  const ravn = await startRavn({ deliver });
  const waits = [];
  const mint = async () => (await (await fetch(ravn.oidcRequestUrl)).json()).value;
  const r = await sendToRavn(`${ravn.origin}/attestations/deliver`, {
    jobId: JOB,
    body: JSON.stringify({ schema: "ravn.profile-bundle/v0", digest: "{}", attestation: {} }),
    waits: [2_000, 10_000],
    timeoutMs: 5_000,
    maxWaitMs: 60_000,
    mint,
    log: () => {},
    sleep: async (ms) => waits.push(ms),
    ...options,
  });
  await ravn.close();
  return { ...r, waits, calls: ravn.deliveries };
}

test("sending stops after its last wait, and remembers that a try may have arrived", async () => {
  const dropped = await send(["drop", "drop-after", "drop"]);
  assert.deepEqual([dropped.status, dropped.lost, dropped.tries, dropped.waits], [0, true, 3, [2000, 10000]]);
  assert.ok(dropped.calls.every((c) => c.fresh));

  const busy = { ...refusal(503, "busy"), headers: { "retry-after": "7" } };
  const r = await send([busy, "drop", refusal(503, "busy")]);
  assert.deepEqual([r.status, r.body.code, r.lost, r.waits], [503, "busy", true, [7000, 10000]]);

  const noToken = await send([], { mint: async () => { throw new Error("no token today"); } });
  assert.deepEqual([noToken.status, noToken.why, noToken.lost, noToken.calls.length], [0, "no token today", false, 0]);
});

// ── Every other way to stop, for both deliveries.

const H1_WORDS = `${HANDLE} can't be shown to this token`;
const h1Refuses = { respond: (c) => (c.path === "/v1/reports" ? { status: 403, body: { errors: [{ detail: H1_WORDS }] } } : null) };

for (const delivery of ["DIRECT", "LOOK_FIRST"]) {
  test(`${delivery}: a HackerOne failure is reported with its status and its words, which a public log leaves out`, async () => {
    const [r, shown] = await Promise.all([runJob({ delivery, h1: h1Refuses }), runJob({ delivery, h1: h1Refuses, visibility: "private" })]);
    for (const x of [r, shown]) {
      assert.equal(x.state, "failure");
      assert.deepEqual([x.artifacts, x.left, x.deliveries], [[], [], []]);
      const { step, status, message } = x.reports[0].body;
      assert.deepEqual([x.reports.length, step, status], [1, "Export the program", "403"]);
      assert.match(message, /^HackerOne refused access \(HTTP 403\) while listing reports, page 1/);
      assert.ok(message.includes(`HackerOne said: ${H1_WORDS}`), message);
      assert.equal(x.log.includes(H1_WORDS), x === shown);
      assert.equal(x.log.includes(FULL_REASON), x === r);
      assert.ok(!message.includes(H1_TOKEN));
      assert.match(x.log, /Ravn was told why this run stopped/);
    }
    assertQuiet(r);
  });

  test(`${delivery}: a signing failure is reported with what the tool said, unless that holds a token`, async () => {
    const jwt = "eyJhbGciOi.eyJzdWIi.c2ln";
    const cases = [
      ["Error: signing: getting signer: 503", true],
      [`Error: bad token ${jwt}`, false],
      [`Error: bad token ${REQUEST_TOKEN}`, false],
    ];
    const runs = await Promise.all(cases.map(([cosignSays]) => runJob({ delivery, cosignSays })));
    runs.forEach((r, i) => {
      const [words, kept] = cases[i];
      assert.equal(r.state, "failure");
      assert.deepEqual([r.artifacts, r.did.deliver, r.did.upload], [[], "skipped", "skipped"]);
      if (delivery === "DIRECT") assert.deepEqual(r.left, []);
      const { step, message } = r.reports[0].body;
      assert.equal(step, "Sign the file");
      assert.equal(message.includes(words), kept, message);
      assert.ok(!r.reports[0].text.includes(jwt) && !r.reports[0].text.includes(REQUEST_TOKEN));
      if (kept) assertQuiet(r);
    });
  });

  test(`${delivery}: a cancelled run is reported, and leaves nothing it shouldn't`, async () => {
    for (const cancelAt of ["export", "sign", delivery === "DIRECT" ? "deliver" : "upload"]) {
      const r = await runJob({ delivery, cancelAt });
      assert.equal(r.state, "cancelled");
      assert.deepEqual(r.artifacts, []);
      if (delivery === "DIRECT") assert.deepEqual(r.left, []);
      // Cancelled before the job was fetched, there's nothing to tell Ravn about.
      assert.equal(r.reports.length, cancelAt === "export" ? 0 : 1);
      if (r.reports.length) assert.match(r.reports[0].body.message, /cancelled, or it reached its time limit/);
      assertQuiet(r);
    }
  });

  test(`${delivery}: a report that can't be sent is a warning, and the real error stands`, async () => {
    const lost = [refusal(404, "no-binding"), { status: 500, body: "oops", headers: { "retry-after": "3600" } }];
    for (const answer of lost) {
      const r = await runJob({ delivery, h1: h1Refuses, ravn: { failure: [answer] } });
      assert.equal(r.state, "failure");
      assert.equal(r.did["(Tell Ravn why the run stopped)"], "success");
      assert.match(r.log, /^::error::HackerOne refused access/m);
      assert.equal(r.log.match(/^::error::/gm).length, 1);
      assert.ok(!r.log.includes(FULL_REASON), "it isn't there");
      assert.match(r.log, /::warning::Ravn couldn't be told that this run stopped\. It answered HTTP (404 \(no-binding\)|500)\./);
      assertQuiet(r);
    }
  });
}

test("a HackerOne message holding the token is in neither the log nor the report", async () => {
  const h1 = { respond: () => ({ status: 403, body: { errors: [{ detail: `${HANDLE}: token ${H1_TOKEN} refused` }] } }) };
  const r = await runJob({ h1 });
  assertFailedDirect(r);
  assert.match(r.reports[0].body.message, /HackerOne said: \(message withheld/);
  assert.ok(!r.log.includes(FULL_REASON));
});

test("a program the token can't read is named in the report, and not in a public log", async () => {
  const r = await runJob({ h1: { programs: [] } });
  assertFailedDirect(r);
  assert.match(r.reports[0].body.message, /^This token can't read the program "kestrel"\./);
  assert.ok(!r.log.includes("kestrel"));
  assert.ok(r.log.includes(FULL_REASON));
});

test("a long HackerOne message still leaves room for what to try", async () => {
  const h1 = { respond: () => ({ status: 403, body: { errors: [{ detail: "x".repeat(5000) }] } }) };
  const { message } = (await runJob({ h1 })).reports[0].body;
  assert.ok(message.includes("x".repeat(1200)) && message.length <= 2000);
  assert.match(message, /Usually missing: read access/);
});

test("a report is sent again when the connection drops", async () => {
  const r = await runJob({ h1: h1Refuses, ravn: { failure: ["drop"] } });
  assert.equal(r.reports.length, 2);
  assert.ok(r.reports.every((x) => x.fresh));
  assert.match(r.log, /Ravn was told/);
});

test("a job this version can't run is reported; one Ravn never gave isn't", async () => {
  const unknown = await runJob({ delivery: "LATER" });
  assert.match(unknown.reports[0].body.message, /delivery is "LATER"/);
  const refused = await runJob({ config: refusal(404, "no-binding") });
  assert.equal(refused.state, "failure");
  for (const r of [unknown, refused]) assert.deepEqual([r.artifacts, r.left, r.did.deliver, r.did.upload], [[], [], "skipped", "skipped"]);
  assert.equal(refused.reports.length, 0);
});

// ── Left on the run.

test("LOOK_FIRST: both files are left on the run, and nothing is sent", async () => {
  const r = await runJob({ delivery: "LOOK_FIRST" });
  assert.equal(r.state, "success", r.log);
  assert.deepEqual(r.artifacts, FILES);
  assert.deepEqual([r.deliveries, r.reports], [[], []]);
  assert.match(r.log, /Delivery: LOOK_FIRST\. The signed file stays on this run/);
  assertQuiet(r);
});

test("LOOK_FIRST: an upload that fails is reported", async () => {
  const r = await runJob({ delivery: "LOOK_FIRST", upload: "failure" });
  assert.deepEqual(r.reports[0].body, { step: "Leave the file on the run", message: "This step failed. Its reason is in the run's log on GitHub." });
});

test("only one step makes an artifact, and only for LOOK_FIRST", () => {
  const makes = STEPS.filter((s) => s.uses?.includes("artifact"));
  assert.deepEqual(makes.map((s) => s.if), ["steps.export.outputs.delivery == 'LOOK_FIRST'"]);
  assert.ok(!/artifact/i.test(STEPS.map((s) => s.run ?? "").join("\n")));
  assert.deepEqual(STEPS.filter((s) => s.if.includes("always()")).map((s) => s.name), ["Remove the file from the runner"]);
});
