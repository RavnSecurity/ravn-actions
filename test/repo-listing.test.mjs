/**
 * #32: a repo listing that FAILED must never be signed as one that came back
 * EMPTY. A real bundle from an account with 209 public repos said
 * `public_count: 0` and `languages: {}`, because `/user/repos` 403'd and the
 * error was caught into `[]`.
 */

import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { REPO, run, scratch } from "./helpers.mjs";
import { startGitHub } from "./mocks.mjs";

const JOB = { id: "0f0e5c1a-3b0d-4c55-a0de-32a1f0c0e032", expiresAt: "2026-12-31T00:00:00.000Z" };

async function collect({ metadata = {}, ...gh } = {}) {
  const config = { version: 1, type: "profile", collectors: [{ provider: "github", metadata }] };
  const cwd = scratch();
  writeFileSync(join(cwd, "ravn-collection-config.json"), JSON.stringify({ job: JOB, config }));
  const mock = await startGitHub(gh);
  const r = await run("collect.mjs", {
    cwd,
    env: {
      RAVN_TOKEN: "ghp_fake_readonly",
      RAVN_ACTOR: "reporter",
      RAVN_GITHUB_API: mock.origin,
      RAVN_NOTABILITY_PATH: join(REPO, "notability/notable-projects.txt"),
    },
  });
  await mock.close();
  assert.equal(r.code, 0, r.out);
  const text = readFileSync(join(cwd, "profile-digest.json"), "utf8");
  const digest = JSON.parse(text);
  const of = (type) => digest.observations.filter((o) => o.type === type);
  return { r, digest, text, of, calls: mock.calls };
}

for (const status of [403, 422]) {
  test(`/user/repos ${status}: public repos and languages still come from the public listing`, async () => {
    const { digest, of, calls } = await collect({ userReposStatus: status, publicRepoCount: 209 });

    assert.ok(calls.includes("GET /users/reporter/repos"), "public listing was not used");
    const [repos] = of("github.repos");
    assert.equal(repos.payload.public_count, 209);
    assert.equal(repos.payload.public_original_count, 167);
    // The private count was not asked for, so the broken endpoint is never touched.
    assert.ok(!("private_count" in repos.payload));
    assert.ok(!calls.includes("GET /user/repos"));

    assert.deepEqual(digest.signals.languages, { Go: 70, TypeScript: 70, Python: 69 });
    assert.equal(of("github.language").length, 3);
  });

  test(`/user/repos ${status} with the private count asked for: unknown, never 0`, async () => {
    const { r, digest, of, text } = await collect({
      userReposStatus: status,
      metadata: { share_private_repo_count: true },
    });

    const [repos] = of("github.repos");
    assert.equal(repos.payload.public_count, 2);
    assert.equal(repos.payload.private_count, null);
    assert.ok(!text.includes('"private_count": 0'));
    assert.ok(digest.warnings.some((w) => w.includes(`-> ${status}`)), digest.warnings.join("\n"));
    assert.match(r.out, new RegExp(`::warning::private repo count unavailable .*-> ${status}`));
    // Languages count public repos only, whatever the private preference.
    assert.deepEqual(digest.signals.languages, { Go: 1, Shell: 1 });
  });

  test(`public listing ${status}: no repo facts at all, and the status is in the log`, async () => {
    const { r, digest, of, text } = await collect({ publicReposStatus: status, userReposStatus: status });

    assert.ok(!text.includes('"public_count": 0'), "a failed listing was recorded as zero repos");
    for (const type of ["github.repos", "github.language", "github.own_repo", "github.security_signal"]) {
      assert.equal(of(type).length, 0, `${type} recorded from a failed listing`);
    }
    assert.equal(digest.signals.repos, undefined);
    assert.equal(digest.signals.languages, undefined);
    assert.equal(digest.unavailable.length, 1);
    assert.ok(digest.unavailable[0].observations.includes("github.language"));
    assert.match(digest.unavailable[0].reason, new RegExp(`-> ${status}`));
    assert.match(r.out, new RegExp(`::warning::public repo listing failed .*-> ${status}`));
    // Everything else in the run still happened.
    assert.ok(of("github.upstream_contribution").length > 0);
  });
}

test("the private count, when the token can see it, counts private repos only", async () => {
  const { of, digest } = await collect({ metadata: { share_private_repo_count: true } });
  const [repos] = of("github.repos");
  assert.equal(repos.payload.public_count, 2);
  assert.equal(repos.payload.private_count, 1);
  assert.equal(digest.unavailable.length, 0);
  // The private repo's language never reaches the breakdown.
  assert.equal(digest.signals.languages.TypeScript, undefined);
  // ravn-platform#1033: every language fact says it is public-only, so a
  // reader can show it beside a shared private count.
  const langs = of("github.language");
  assert.ok(langs.length > 0);
  for (const l of langs) assert.equal(l.payload.scope, "public", JSON.stringify(l));
});
