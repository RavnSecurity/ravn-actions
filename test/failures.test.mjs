/**
 * A GitHub call that failed leaves its facts out and says so. It is never signed
 * as a zero, an empty list or a gap nobody mentions.
 */

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { REPO, run, scratch } from "./helpers.mjs";
import { startGitHub } from "./mocks.mjs";

const JOB = { id: "0f0e5c1a-3b0d-4c55-a0de-32a1f0c0e114", expiresAt: "2026-12-31T00:00:00.000Z" };
const LAST_YEAR = new Date().getUTCFullYear() - 1;
/** What GitHub says. It belongs in a private repository's run log and nowhere else. */
const SAID = "the hidden-org organization refused this";

async function collect(respond, metadata = {}, visibility = "private") {
  const config = {
    version: 1,
    type: "profile",
    collectors: [{ provider: "github", metadata: { lookback_years: 2, share_org_memberships: true, ...metadata } }],
  };
  const cwd = scratch();
  writeFileSync(join(cwd, "ravn-collection-config.json"), JSON.stringify({ job: JOB, config }));
  const mock = await startGitHub({ respond });
  const r = await run("collect.mjs", {
    cwd,
    env: {
      RAVN_TOKEN: "ghp_fake_readonly",
      RAVN_GITHUB_API: mock.origin,
      RAVN_REPO_VISIBILITY: visibility,
      RAVN_NOTABILITY_PATH: join(REPO, "notability/notable-projects.txt"),
    },
  });
  await mock.close();
  assert.equal(r.code, 0, r.out);
  const text = readFileSync(join(cwd, "profile-digest.json"), "utf8");
  const summary = readFileSync(join(cwd, "profile-summary.md"), "utf8");
  const digest = JSON.parse(text);
  return { r, text, summary, digest, of: (type) => digest.observations.filter((o) => o.type === type) };
}

/** The failure is in the log with GitHub's words, and in the digest and summary without them. */
function assertSaid({ r, text, summary, digest }, what, observation) {
  assert.ok(r.stdout.split("\n").some((l) => l.startsWith("::warning::") && l.includes(what) && l.includes(SAID)), r.out);
  assert.ok(digest.warnings.some((w) => w.includes(what)), digest.warnings.join("\n"));
  assert.ok(summary.includes(what), summary);
  assert.ok(digest.unavailable.some((u) => u.observations.includes(observation)));
  assert.ok(!text.includes(SAID) && !summary.includes(SAID), "GitHub's message left the run log");
}

const FAILURES = {
  "a 502": { status: 502, body: { message: SAID } },
  "a GraphQL error": { status: 200, body: { data: null, errors: [{ message: SAID }] } },
};
const isSearch = (c) => c.query?.includes("search(");
const isUpstream = (c) => c.query?.includes("pullRequestContributionsByRepository");
const isTotals = (c) => c.query?.includes("totalCommitContributions");
const inLastYear = (c) => c.variables?.from?.startsWith(String(LAST_YEAR));

for (const [name, answer] of Object.entries(FAILURES)) {
  test(`merged PR search, ${name}: that project is left out, never 0`, async () => {
    const out = await collect((c) => (isSearch(c) && c.variables.q.includes("golang/go") ? answer : null), {
      nominate_repos: ["someone/not-on-the-list"],
    });
    assert.deepEqual(out.of("github.upstream_contribution").map((o) => o.subject), ["someone/not-on-the-list"]);
    assert.equal(out.digest.signals.upstream_contributions, undefined);
    assertSaid(out, "contributions to golang/go not recorded", "github.upstream_contribution");
  });

  test(`contribution totals for one year, ${name}: that year is left out, and named`, async () => {
    const out = await collect((c) => (isTotals(c) && inLastYear(c) ? answer : null));
    const years = [LAST_YEAR - 1, LAST_YEAR + 1];
    assert.deepEqual(out.of("github.contribution_year").map((o) => o.payload.year), years);
    assert.deepEqual(out.digest.signals.contributions_by_year.map((y) => y.year), years);
    assertSaid(out, `contribution totals for ${LAST_YEAR} not recorded`, "github.contribution_year");
  });

  test(`upstream contributions for one year, ${name}: totals over the window are unknown`, async () => {
    const out = await collect((c) => (isUpstream(c) && inLastYear(c) ? answer : null));
    const [go] = out.of("github.upstream_contribution");
    assert.equal(go.subject, "golang/go");
    assert.equal(go.payload.merged_prs, 7, "the merged count does not depend on the failed year");
    for (const key of ["prs_opened", "commits", "first_year", "last_year"]) assert.equal(go.payload[key], null, key);
    assert.match(out.summary, /7 merged PRs, unknown commits/);
    assertSaid(out, `upstream contributions in ${LAST_YEAR} could not be read`, "github.upstream_contribution");
  });
}

test("every year failing leaves no empty list or zero count behind", async () => {
  const { digest, summary } = await collect((c) => (isTotals(c) || isUpstream(c) ? FAILURES["a 502"] : null));
  assert.equal(digest.signals.contributions_by_year, undefined);
  assert.equal(digest.signals.upstream_contributions, undefined);
  assert.doesNotMatch(summary, /0 commits\+PRs/);
});

test("an answer with no count in it is a failure too", async () => {
  const { of } = await collect((c) => (isSearch(c) ? { body: { data: { search: null } } } : null));
  assert.deepEqual(of("github.upstream_contribution"), []);
});

test("a failed organization lookup is not an empty one", async () => {
  const out = await collect((c) => (c.path.endsWith("/orgs") ? { status: 403, body: { message: SAID } } : null));
  assert.equal(out.digest.signals.public_orgs, undefined);
  assert.deepEqual(out.of("github.org"), []);
  assertSaid(out, "organization memberships not recorded", "github.org");
});

test("nothing failed: every fact is there and nothing is unavailable", async () => {
  const { digest, of } = await collect(() => null);
  assert.deepEqual(digest.unavailable, []);
  assert.equal(digest.signals.upstream_contributions, 1);
  assert.equal(of("github.contribution_year").length, 3);
  assert.equal(of("github.org").length, 1);
  assert.equal(of("github.upstream_contribution")[0].payload.commits, 33);
});

for (const visibility of ["public", ""]) {
  test(`visibility "${visibility}": no failed lookup prints GitHub's message anywhere`, async () => {
    for (const answer of Object.values(FAILURES)) {
      const { r, text, summary } = await collect(
        (c) => (c.path === "/user" ? null : answer),
        { share_private_repo_count: true },
        visibility,
      );
      assert.ok(!(r.out + text + summary).includes("hidden-org"), r.out);
      assert.match(r.stdout, /::warning::contribution totals for \d+ not recorded/);
      assert.match(r.stdout, /held back because .*curl .* -d '\{"query":"query\(\$login/);
      assert.ok(!text.includes("held back") && !summary.includes("held back"));
    }
  });
}

test("the command it prints is the call that failed: run in a shell, it gets the message", async () => {
  const mock = await startGitHub({
    respond: (c) => (isTotals(c) ? { status: 403, body: { message: `${SAID} ${c.variables.login}` } } : null),
  });
  const cwd = scratch();
  const config = { version: 1, type: "profile", collectors: [{ provider: "github", metadata: { lookback_years: 1 } }] };
  writeFileSync(join(cwd, "ravn-collection-config.json"), JSON.stringify({ job: JOB, config }));
  const r = await run("collect.mjs", { cwd, env: { RAVN_TOKEN: "ghp_fake_readonly", RAVN_GITHUB_API: mock.origin } });
  const command = r.stdout.match(/run this locally: (curl .*)/)?.[1];
  assert.ok(command, r.out);
  const { stdout } = await promisify(execFile)("bash", ["-c", command], {
    env: { PATH: process.env.PATH, RAVN_READONLY_TOKEN: "ghp_fake_readonly" },
  });
  await mock.close();
  assert.equal(JSON.parse(stdout).message, `${SAID} reporter`);
});
