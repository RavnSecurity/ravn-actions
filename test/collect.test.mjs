/**
 * The digest, and the one property that matters about it.
 *
 * ❗`actions/attest-build-provenance` signs the SHA-256 of profile-digest.json.
 * So "the config is in the digest" is only worth something if the config is in
 * THE BYTES THAT WERE HASHED — not beside them in the envelope, not in an
 * artifact sidecar, either of which anyone can strip or swap while the
 * signature keeps verifying. The proof below therefore hashes the file exactly
 * as the workflow does, then shows the hash MOVES when either field is removed.
 * A field whose removal does not change the hash was never covered by it.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { REPO, run, scratch } from "./helpers.mjs";
import { startGitHub } from "./mocks.mjs";

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const JOB = { id: "6b1f0a3e-1f7c-4a2b-9f11-6c9a2f0f7e21", expiresAt: "2026-08-24T21:00:00.000Z" };

test("the resolved config and the job id are inside the hashed bytes", async () => {
  const config = JSON.parse(
    readFileSync(join(REPO, "test/fixtures/collection-config-github-metadata.json"), "utf8"),
  );
  const cwd = scratch();
  writeFileSync(join(cwd, "ravn-collection-config.json"), JSON.stringify({ job: JOB, config }));

  const gh = await startGitHub();
  const r = await run("collect.mjs", {
    cwd,
    env: {
      RAVN_TOKEN: "ghp_fake_readonly",
      RAVN_GITHUB_API: gh.origin,
      RAVN_NOTABILITY_PATH: join(REPO, "notability/notable-projects.txt"),
    },
  });
  await gh.close();
  assert.equal(r.code, 0, r.out);

  // ── hash exactly what the workflow attests: the file, as bytes.
  const bytes = readFileSync(join(cwd, "profile-digest.json"));
  const attested = sha256(bytes);

  // ── the fields are IN those bytes, found by searching the bytes themselves.
  const text = bytes.toString("utf8");
  assert.ok(text.includes(`"job_id": "${JOB.id}"`), "job_id is not in the hashed bytes");
  assert.ok(text.includes('"collection_config"'), "collection_config is not in the hashed bytes");
  assert.ok(text.includes('"share_wishful_thinking": true'), "the delivered config is not verbatim");

  const digest = JSON.parse(text);
  assert.equal(digest.job_id, JOB.id);
  assert.deepEqual(digest.collection_config, config);
  // Resolved preferences: delivered keys applied, unknown key dropped and
  // reported, everything unmentioned left at the conservative default.
  assert.equal(digest.redaction.share_org_memberships, true);
  assert.equal(digest.redaction.lookback_years, 2);
  assert.equal(digest.redaction.share_private_repo_count, false);
  assert.equal(digest.redaction.share_wishful_thinking, undefined);
  assert.ok(
    digest.warnings.some((w) => w.includes("share_wishful_thinking")),
    "an ignored config key should be visible in the digest",
  );

  // ── the proof: remove either field and the attested hash is a different hash.
  const without = (key) => {
    const clone = JSON.parse(text);
    delete clone[key];
    return sha256(Buffer.from(`${JSON.stringify(clone, null, 2)}`, "utf8"));
  };
  const strippedJob = without("job_id");
  const strippedConfig = without("collection_config");
  assert.notEqual(strippedJob, attested);
  assert.notEqual(strippedConfig, attested);

  // Same serializer, nothing removed: the round trip itself is byte-identical,
  // so the differences above are the fields and not the re-serialization.
  const roundTrip = sha256(Buffer.from(`${JSON.stringify(JSON.parse(text), null, 2)}`, "utf8"));
  assert.equal(roundTrip, attested, "round-trip must be byte-identical for the proof to hold");

  console.log("");
  console.log("  attested sha256(profile-digest.json)      %s", attested);
  console.log("  same bytes, round-tripped through JSON    %s  (identical)", roundTrip);
  console.log("  with job_id removed                       %s  (moves)", strippedJob);
  console.log("  with collection_config removed            %s  (moves)", strippedConfig);
  console.log("");
  console.log("  first 24 lines of the bytes that were hashed:");
  for (const line of text.split("\n").slice(0, 24)) console.log(`    ${line}`);

  // The rest of the run still works: sharing preferences were honoured, and the
  // notability distinction survives.
  const upstream = digest.observations.filter((o) => o.type === "github.upstream_contribution");
  assert.deepEqual(
    upstream.map((o) => [o.subject, o.payload.notable, o.payload.nominated]),
    [
      ["golang/go", true, false],
      ["someone/not-on-the-list", false, true],
    ],
  );
  // A private repository never appears, by name or otherwise.
  assert.ok(!text.includes("acme/internal-thing"));
  assert.equal(digest.assertions.length, 1);
});

test("no delivered config means no run — there is no collect-with-defaults path", async () => {
  const gh = await startGitHub();
  const r = await run("collect.mjs", {
    cwd: scratch(),
    env: { RAVN_TOKEN: "ghp_fake_readonly", RAVN_GITHUB_API: gh.origin },
  });
  await gh.close();

  assert.equal(r.code, 1);
  assert.match(r.stderr, /No collection config at ravn-collection-config\.json/);
  assert.match(r.stderr, /runs after scripts\/fetch-config\.mjs/);
});

/** Run the collector against a mock GitHub, with a valid delivered config. */
async function collect({ env = {}, ...github } = {}) {
  const cwd = scratch();
  const config = { version: 1, type: "profile", collectors: [{ provider: "github", metadata: {} }] };
  writeFileSync(join(cwd, "ravn-collection-config.json"), JSON.stringify({ job: JOB, config }));
  const gh = await startGitHub(github);
  const r = await run("collect.mjs", {
    cwd,
    env: { RAVN_TOKEN: "ghp_fake_readonly", RAVN_GITHUB_API: gh.origin, ...env },
  });
  await gh.close();
  return { r, calls: gh.calls, digest: join(cwd, "profile-digest.json") };
}

test("no token stops the run and names the secret to add", async () => {
  const { r, calls, digest } = await collect({ env: { RAVN_TOKEN: "" } });
  assert.equal(r.code, 1);
  assert.match(r.stderr, /::error::RAVN_READONLY_TOKEN is not set\. Add it as a repository secret/);
  assert.deepEqual(calls, []);
  assert.ok(!existsSync(digest));
});

for (const status of [401, 403, 500]) {
  test(`/user ${status} stops the run: no other account source is tried`, async () => {
    // RAVN_ACTOR set on purpose: it names an account the mock would resolve.
    const { r, calls, digest } = await collect({ userStatus: status, env: { RAVN_ACTOR: "someone-else" } });
    assert.equal(r.code, 1, r.out);
    assert.match(r.stderr, new RegExp(`which account RAVN_READONLY_TOKEN belongs to \\(GET /user -> ${status}\\)`));
    assert.deepEqual(calls, ["GET /user"]);
    assert.ok(!existsSync(digest), "a digest was written");
  });
}

for (const token of ["gho_app", "ghu_app", "ghs_app", "0123456789abcdef0123456789abcdef01234567"]) {
  test(`a token that is not a personal access token is refused unused: ${token.slice(0, 4)}`, async () => {
    const { r, calls, digest } = await collect({ env: { RAVN_TOKEN: token } });
    assert.equal(r.code, 1);
    assert.match(r.stderr, /::error::RAVN_READONLY_TOKEN is not a personal access token/);
    assert.deepEqual(calls, [], "the token was sent somewhere");
    assert.ok(!existsSync(digest));
    assert.ok(!r.out.includes(token), "the token was printed");
  });
}

for (const token of ["github_pat_fake", "ghp_fake"]) {
  test(`a personal access token is accepted: ${token}`, async () => {
    const { r } = await collect({ env: { RAVN_TOKEN: token } });
    assert.equal(r.code, 0, r.out);
  });
}

/** `/user` answers like this; the advice must match the first pattern and not the second. */
const BLAMES_TOKEN = /expired|Create a new one|token's permissions/;
const USER_FAILURES = [
  ["401", { status: 401, body: { message: "Bad credentials" } }, /expired or revoked/, /rate-limiting|re-run later/],
  ["403", { status: 403, body: { message: "Resource protected by SAML" } }, /token's permissions/, /rate-limiting|expired/],
  ["403 with no quota left", { status: 403, headers: { "x-ratelimit-remaining": "0" }, body: { message: "Slow down" } }, /rate-limiting/, BLAMES_TOKEN],
  ["403 rate limit, by its message", { status: 403, body: { message: "You have exceeded a secondary rate limit" } }, /rate-limiting/, BLAMES_TOKEN],
  ["429", { status: 429, body: { message: "Too many requests" } }, /rate-limiting/, BLAMES_TOKEN],
  ["503", { status: 503, body: { message: "Unicorn" } }, /token is not the problem/, BLAMES_TOKEN],
];
for (const [name, answer, says, never] of USER_FAILURES) {
  test(`/user ${name}: GitHub's reason is shown, and the advice fits it`, async () => {
    for (const visibility of ["private", "public"]) {
      const { r } = await collect({
        env: { RAVN_REPO_VISIBILITY: visibility },
        respond: ({ path }) => (path === "/user" ? answer : null),
      });
      assert.equal(r.code, 1);
      assert.equal(r.stderr.includes(`GitHub said: ${answer.body.message}`), visibility === "private", r.stderr);
      assert.match(r.stderr, says);
      assert.doesNotMatch(r.stderr, never);
    }
  });
}

test("GitHub unreachable: the token is not blamed", async () => {
  const { r } = await collect({ env: { RAVN_GITHUB_API: "http://127.0.0.1:1" } });
  assert.equal(r.code, 1);
  assert.match(r.stderr, /GET \/user -> no response/);
  assert.match(r.stderr, /token is not the problem/);
});

test("a GitHub message that holds the token is not printed", async () => {
  const { r } = await collect({
    env: { RAVN_REPO_VISIBILITY: "private" },
    respond: () => ({ status: 401, body: { message: "Bad token ghp_fake_readonly" } }),
  });
  assert.equal(r.code, 1);
  assert.match(r.stderr, /GitHub said: \(message withheld/);
  assert.ok(!r.out.includes("ghp_fake_readonly"));
});

for (const [visibility, why] of [
  ["public", "this log is public"],
  ["internal", "this log may be public"],
  ["", "this log may be public"],
  [undefined, "this log may be public"],
]) {
  test(`visibility ${JSON.stringify(visibility)}: GitHub's message is held back, with the way to see it`, async () => {
    const { r } = await collect({
      env: visibility === undefined ? {} : { RAVN_REPO_VISIBILITY: visibility },
      respond: () => ({ status: 403, body: { message: "hidden-org forbids this token" } }),
    });
    assert.equal(r.code, 1);
    assert.ok(!r.out.includes("hidden-org"), r.out);
    assert.match(r.stderr, /GET \/user -> 403/);
    assert.match(r.stderr, /token's permissions/);
    const held = r.stderr.split("\n").filter((l) => l.includes(`held back because ${why}`));
    assert.equal(held.length, 1, r.stderr);
    assert.match(held[0], /run this locally: curl -sS -H "Authorization: Bearer \$RAVN_READONLY_TOKEN" 'http[^']+\/user'$/);
    assert.ok(!r.out.includes("ghp_fake_readonly"));
  });
}
