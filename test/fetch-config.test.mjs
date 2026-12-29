/**
 * The preflight step: mint, fetch, print, check secrets — and refuse loudly.
 *
 * ❗Every failing case here is one a reporter would otherwise debug alone, with
 * a symptom that points somewhere other than the cause. That is what these
 * assert: not that the collector stops, but that it says the true reason.
 */

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { REPO, run, scratch } from "./helpers.mjs";
import { startRavn } from "./mocks.mjs";

const FIXTURE = JSON.parse(
  readFileSync(join(REPO, "test/fixtures/collection-config-v1.json"), "utf8"),
);
const JOB = { id: "6b1f0a3e-1f7c-4a2b-9f11-6c9a2f0f7e21", expiresAt: "2026-08-24T21:00:00.000Z" };

const envFor = (ravn, extra = {}) => ({
  ACTIONS_ID_TOKEN_REQUEST_URL: ravn.oidcRequestUrl,
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: "runtime-request-token",
  RAVN_DEV_BASE_URL: ravn.origin,
  RAVN_READONLY_TOKEN: "ghp_fake_readonly",
  // ❗Present because the shared fixture asks for the `hackerone` collector too,
  //   and that provider is implemented now. Preflight refuses a run whose config
  //   names a secret the runner does not have — which is the whole point of it,
  //   and is what caught this fixture naming `H1_TOKEN`, a name no collector has
  //   ever read.
  H1_API_IDENTIFIER: "ravn-collector-token",
  H1_API_TOKEN: "h1_fake_token",
  ...extra,
});

test("a provider this collector version cannot run is skipped, not demanded", async () => {
  /*
   * ❗The property, kept alive after `hackerone` stopped being the example of
   * it. A config naming a provider we have not built yet must warn and carry on
   * — not fail preflight demanding a secret that nothing would read. That is a
   * forward-compatibility promise: Ravn can start delivering a new provider
   * before every reporter's pinned collector SHA understands it.
   */
  const config = {
    version: 1,
    type: "profile",
    collectors: [
      { provider: "github", required: { secrets: ["RAVN_READONLY_TOKEN"] }, metadata: {} },
      { provider: "gitlab", required: { secrets: ["GITLAB_TOKEN"] }, metadata: {} },
    ],
  };
  const ravn = await startRavn({ respond: () => ({ status: 200, body: { job: JOB, config } }) });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", { cwd, env: envFor(ravn) });
  await ravn.close();

  assert.equal(r.code, 0, r.out);
  assert.match(r.stdout, /::warning::Config asks for provider 'gitlab'/);
  assert.match(r.stdout, /Preflight OK — providers to run: github/);
  // And crucially: it did NOT demand GITLAB_TOKEN, which nothing would read.
  assert.ok(!/GITLAB_TOKEN/.test(r.stderr), r.stderr);
});

test("fetches, echoes verbatim, and writes the config for the collector", async () => {
  const ravn = await startRavn({ respond: () => ({ status: 200, body: { job: JOB, config: FIXTURE } }) });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", { cwd, env: envFor(ravn) });
  await ravn.close();

  assert.equal(r.code, 0, r.out);

  // The audience is Ravn's, explicitly. GitHub's default audience is the repo
  // owner's URL, which every repo in every org already holds — not a credential.
  assert.equal(ravn.seen.audience, "https://ravnsecurity.io");
  assert.equal(ravn.seen.bearer, "Bearer header.payload.signature");
  // ADR §4: the token, and nothing else. A body would be unauthenticated input.
  assert.equal(ravn.seen.method, "POST");
  assert.equal(ravn.seen.bodyBytes, 0);

  // D12 half one — printed before anything is collected.
  assert.match(r.stdout, /Resolved collection config \(as delivered by Ravn, verbatim\)/);
  assert.match(r.stdout, /"provider": "github"/);
  assert.match(r.stdout, new RegExp(JOB.id));
  assert.match(r.stdout, /share_private_repo_count: false/);
  // ❗Both providers now run. `hackerone` used to be the example of one this
  //   collector version could not execute — implementing it is what changed
  //   this line, and leaving the old assertion would have asserted a skip that
  //   no longer happens.
  assert.match(r.stdout, /Preflight OK — providers to run: github, hackerone/);

  // The EXACT bytes Ravn sent, on disk for the digest to embed.
  const written = readFileSync(join(cwd, "ravn-collection-config.json"), "utf8");
  assert.deepEqual(JSON.parse(written), { job: JOB, config: FIXTURE });
  // The OIDC token is masked, and never printed.
  assert.match(r.stdout, /::add-mask::header\.payload\.signature/);
});

test("no OIDC endpoint names the real cause, not the symptom", async () => {
  const ravn = await startRavn({ respond: () => ({ status: 200, body: { job: JOB, config: FIXTURE } }) });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", {
    cwd,
    env: { ...envFor(ravn), ACTIONS_ID_TOKEN_REQUEST_URL: "" },
  });
  await ravn.close();

  assert.equal(r.code, 1);
  assert.match(r.stderr, /No OIDC token endpoint available/);
  assert.match(r.stderr, /permissions: id-token: write/);
  assert.match(r.stderr, /policy disables OIDC/);
});

test("each refusal code is surfaced with its deeplink, and nothing is collected", async () => {
  const cases = [
    [401, "invalid-token", "https://apps.ravnsecurity.io/app/profile/help/invalid-token"],
    [403, "event-not-dispatch", "https://apps.ravnsecurity.io/app/profile/help/event-not-dispatch"],
    [404, "no-binding", "https://apps.ravnsecurity.io/app/profile/new?repo=reporter%2Fravn-attestations"],
    [409, "repo-mismatch", "https://apps.ravnsecurity.io/app/profile/jobs/abc"],
    [409, "job-locked", "https://apps.ravnsecurity.io/app/profile/jobs/abc/clone"],
    [410, "job-expired", "https://apps.ravnsecurity.io/app/profile/jobs/abc/renew"],
  ];

  for (const [status, code, link] of cases) {
    const ravn = await startRavn({
      respond: () => ({ status, body: { code, message: `refused: ${code}`, link } }),
    });
    const cwd = scratch();
    const r = await run("fetch-config.mjs", { cwd, env: envFor(ravn) });
    await ravn.close();

    assert.equal(r.code, 1, `${code} should stop the run`);
    assert.match(r.stderr, new RegExp(`Ravn refused the config request: ${code} \\(HTTP ${status}\\)`));
    assert.match(r.stderr, new RegExp(link.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.match(r.stderr, /Nothing was collected\./);
    assert.throws(() => readFileSync(join(cwd, "ravn-collection-config.json")));
  }
});

test("a refusal with no deeplink still lands the reporter somewhere real", async () => {
  const ravn = await startRavn({ respond: () => ({ status: 404, body: { code: "no-binding" } }) });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", { cwd, env: envFor(ravn) });
  await ravn.close();

  assert.equal(r.code, 1);
  assert.match(r.stderr, /No active collection job for this owner\/repo/);
  assert.match(r.stderr, /https:\/\/apps\.ravnsecurity\.io\/app\/profile {2}\(Ravn sent no deeplink/);
});

// ❗Neither attestation switch may read as "your collector is wrong". A reporter
// who sees *not approved* goes and edits a repo that is fine (open-reporters, Step 2).
const NOT_APPROVED = /not[- ]approved|isn't approved|is not approved/i;

const SUPPORT = "help-desk-7f3a@ravn.test"; // a value no code path could have hard-coded
const esc = (v) => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// Staff's reason for flipping a switch. It must never reach the run log.
const REASON = "SECRET-STAFF-REASON: suspected token farming, ticket OPS-4411";

const refuse = async (body, status = 403) => {
  const ravn = await startRavn({ respond: () => ({ status, body }) });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", { cwd, env: envFor(ravn) });
  await ravn.close();
  return { r, cwd };
};

test("attestation_paused says paused for everyone, offers Contact support, and never not-approved", async () => {
  const help = "https://apps.ravnsecurity.io/app/profile/help/attestation_paused";
  const { r, cwd } = await refuse({ code: "attestation_paused", help, support: SUPPORT });

  assert.equal(r.code, 1);
  assert.match(r.stderr, /Ravn refused the config request: attestation_paused \(HTTP 403\)/);
  assert.match(
    r.stderr,
    /Attestation is paused for everyone right now\. Nothing you've already attested is affected\. Try again later\./,
  );
  assert.match(r.stderr, new RegExp(`Contact support: ${esc(SUPPORT)} +— quote the code attestation_paused`));
  assert.match(r.stderr, /Subject: \[Ravn\] Attestation — attestation_paused/);
  assert.ok(r.stderr.includes(help));
  assert.doesNotMatch(r.stderr, NOT_APPROVED);
  assert.doesNotMatch(r.stderr, /recognises/);
  assert.match(r.stderr, /Nothing was collected\./);
  assert.throws(() => readFileSync(join(cwd, "ravn-collection-config.json")));
});

test("attestation_blocked prints the support address Ravn sent, the code, and the subject", async () => {
  const cases = [
    ["support field", { support: SUPPORT, help: "https://apps.ravnsecurity.io/app/profile" }],
    ["mailto link", { link: `mailto:${SUPPORT}?subject=%5BRavn%5D%20Attestation` }],
  ];
  for (const [name, extra] of cases) {
    const { r, cwd } = await refuse({ code: "attestation_blocked", ...extra });

    assert.equal(r.code, 1, name);
    assert.match(r.stderr, /Ravn refused the config request: attestation_blocked \(HTTP 403\)/, name);
    assert.match(
      r.stderr,
      /Attestation is turned off for your account\. Your profile and everything you've attested are kept\./,
      name,
    );
    assert.match(r.stderr, new RegExp(`Contact support: ${esc(SUPPORT)} +— quote the code attestation_blocked`), name);
    assert.match(r.stderr, /Subject: \[Ravn\] Attestation — attestation_blocked/, name);
    assert.doesNotMatch(r.stderr, /mailto:/, name);
    assert.doesNotMatch(r.stderr, NOT_APPROVED, name);
    assert.doesNotMatch(r.stderr, /Ravn sent no deeplink/, name);
    assert.throws(() => readFileSync(join(cwd, "ravn-collection-config.json")), name);
  }
});

test("paused and blocked with no address say so, rather than inventing one", async () => {
  for (const code of ["attestation_paused", "attestation_blocked"]) {
    const { r } = await refuse({ code });
    assert.equal(r.code, 1, code);
    assert.match(
      r.stderr,
      new RegExp(`Contact support: \\(Ravn sent no support address with this refusal\\) +— quote the code ${code}`),
      code,
    );
    assert.match(r.stderr, new RegExp(`Subject: \\[Ravn\\] Attestation — ${code}`), code);
    assert.doesNotMatch(r.stderr, /@/, code);
    assert.doesNotMatch(r.stderr, NOT_APPROVED, code);
  }
});

test("attestation_unavailable says try again shortly, with no support detour and never not-approved", async () => {
  const { r, cwd } = await refuse({ code: "attestation_unavailable", support: SUPPORT }, 503);

  assert.equal(r.code, 1);
  assert.match(r.stderr, /Ravn refused the config request: attestation_unavailable \(HTTP 503\)/);
  assert.match(r.stderr, /Attestation is temporarily unavailable: Ravn couldn't check right now\. Try again in a minute\./);
  // A transient gap is not something to email about.
  assert.doesNotMatch(r.stderr, /Contact support|Subject:/);
  assert.doesNotMatch(r.stderr, NOT_APPROVED);
  assert.doesNotMatch(r.stderr, /recognises/);
  assert.match(r.stderr, /Nothing was collected\./);
  assert.throws(() => readFileSync(join(cwd, "ravn-collection-config.json")));
});

test("no attestation refusal ever prints the reason Ravn sent", async () => {
  for (const code of ["attestation_paused", "attestation_blocked", "attestation_unavailable"]) {
    for (const body of [
      { code, message: REASON, support: SUPPORT },
      { error: { code, message: REASON, support: SUPPORT } },
    ]) {
      const { r } = await refuse(body);
      assert.equal(r.code, 1, code);
      assert.match(r.stderr, new RegExp(`refused the config request: ${code}`), code);
      assert.ok(!r.out.includes("SECRET-STAFF-REASON"), `${code} leaked the reason:\n${r.out}`);
    }
  }
});

test("other refusals still print Ravn's message", async () => {
  const { r } = await refuse({ code: "invalid-token", message: "audience mismatch" }, 401);
  assert.match(r.stderr, /audience mismatch/);
});

test("a 200 that isn't JSON says so, with the status and what came back", async () => {
  const ravn = await startRavn({ respond: () => ({ status: 200, body: "<html>hello</html>" }) });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", { cwd, env: envFor(ravn) });
  await ravn.close();
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /::error::Ravn returned HTTP 200 with a body that is not JSON:/);
  assert.match(r.out, /<html>hello<\/html>/);
  assert.ok(!existsSync(join(cwd, "ravn-collection-config.json")));
});

test("a missing required secret fails in preflight, naming the secret", async () => {
  const ravn = await startRavn({ respond: () => ({ status: 200, body: { job: JOB, config: FIXTURE } }) });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", {
    cwd,
    env: { ...envFor(ravn), RAVN_READONLY_TOKEN: "" },
  });
  await ravn.close();

  assert.equal(r.code, 1);
  assert.match(r.stderr, /Preflight failed/);
  assert.match(r.stderr, /RAVN_READONLY_TOKEN {2}\(required by the 'github' collector\)/);
  assert.match(r.stderr, /Nothing has been collected/);
  // The reporter still sees the config they were handed, even on a failed run.
  assert.match(r.stdout, /Resolved collection config/);
  assert.throws(() => readFileSync(join(cwd, "ravn-collection-config.json")));
});

test("the PAT is required even when the config does not list it", async () => {
  const config = { version: 1, type: "profile", collectors: [{ provider: "github", metadata: {} }] };
  const ravn = await startRavn({ respond: () => ({ status: 200, body: { job: JOB, config } }) });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", { cwd, env: envFor(ravn, { RAVN_READONLY_TOKEN: "" }) });
  await ravn.close();

  assert.equal(r.code, 1);
  assert.match(r.stderr, /RAVN_READONLY_TOKEN {2}\(required by the 'github' collector\)/);
  assert.match(r.stderr, /github\.com\/settings\/personal-access-tokens\/new/);
  assert.throws(() => readFileSync(join(cwd, "ravn-collection-config.json")));
});

test("a config this collector version cannot execute is refused, not guessed at", async () => {
  const ravn = await startRavn({
    respond: () => ({ status: 200, body: { job: JOB, config: { version: 2, type: "profile", collectors: [] } } }),
  });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", { cwd, env: envFor(ravn) });
  await ravn.close();

  assert.equal(r.code, 1);
  assert.match(r.stderr, /config\.version must be 1, got 2/);
  assert.match(r.stderr, /config\.collectors must be a non-empty array/);
});

/**
 * ── ❗The boundary gate (#11) ───────────────────────────────────────────────
 *
 * Everything above this line drives the collector with bodies THIS repo wrote.
 * That is why #11 survived: svc-reputation asserted it emits `help`, the
 * collector asserted it renders `link`, both suites were green, and every
 * refusal in production dropped its deeplink and sent the reporter to the
 * portal root instead. Two correct halves of two different contracts.
 *
 * So these tests use no fixture of our own invention. `test/fixtures/
 * refusals-live.json` holds response bodies captured verbatim from prod with
 * curl — provenance, exact request and capture time are recorded in its
 * `_source` block — and the mock replays those bytes unchanged.
 *
 * The expected deeplink is read OUT of the captured body rather than written
 * down here. That is the whole trick: if the endpoint renames the field again,
 * or stops sending a deeplink at all, a recapture makes this fail instead of
 * quietly agreeing with whatever the collector happens to read.
 */

const LIVE = JSON.parse(readFileSync(join(REPO, "test/fixtures/refusals-live.json"), "utf8"));

/** The deeplink as the SERVER sends it, whatever it chose to call the field. */
const sentDeeplink = (body) => body.help ?? body.link ?? body.url;

test("the captured refusals are real captures, and each still carries a deeplink", () => {
  assert.ok(LIVE._source?.endpoint, "fixture has lost its provenance block — recapture it");
  assert.ok(LIVE.captures.length >= 2, "at least two captured refusals, or this proves little");

  for (const c of LIVE.captures) {
    const body = JSON.parse(c.bodyText);
    assert.ok(c.request.startsWith("curl "), `${c.name}: no request recorded, so it is not a capture`);
    assert.ok(Date.parse(c.capturedAt), `${c.name}: no capture time recorded`);
    assert.ok(c.status >= 400, `${c.name}: a refusal capture should carry a 4xx/5xx status`);
    assert.ok(
      sentDeeplink(body),
      `${c.name}: the captured body carries no deeplink under help/link/url.\n` +
        `If this is a fresh capture, Ravn has stopped sending one — that is the finding, ` +
        `and it is a server-side change, not something to paper over here.\n${c.bodyText}`,
    );
  }
});

for (const c of LIVE.captures) {
  test(`renders the deeplink Ravn really sends: ${c.name} (captured ${c.capturedAt})`, async () => {
    const body = JSON.parse(c.bodyText);
    const expected = sentDeeplink(body);

    // The captured BYTES, replayed — not a re-serialisation of the parsed object.
    const ravn = await startRavn({ respond: () => ({ status: c.status, body: c.bodyText }) });
    const cwd = scratch();
    const r = await run("fetch-config.mjs", { cwd, env: envFor(ravn) });
    await ravn.close();

    assert.equal(r.code, 1, `a refusal must stop the run:\n${r.out}`);
    assert.match(r.stderr, new RegExp(`Ravn refused the config request: ${body.code} \\(HTTP ${c.status}\\)`));
    assert.ok(
      r.stderr.includes(expected),
      `the deeplink Ravn sent (${expected}) never reached the reporter.\n` +
        `This is #11: the field the endpoint uses is not one the collector reads.\n${r.stderr}`,
    );
    // ❗And not merely "a link is present": the portal-root fallback is what #11
    // printed on every single refusal, so its absence is the actual assertion.
    assert.doesNotMatch(r.stderr, /Ravn sent no deeplink with this refusal/);
    assert.match(r.stderr, /Nothing was collected\./);
    assert.throws(() => readFileSync(join(cwd, "ravn-collection-config.json")));
  });
}
