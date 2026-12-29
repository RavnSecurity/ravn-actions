#!/usr/bin/env node
/**
 * Ravn profile collector.
 *
 * Runs INSIDE the reporter's own Actions environment. It may see their full
 * picture (via a read-only PAT they mint), but only aggregate/digested
 * observations are written to profile-digest.json. Private repo names, commit
 * messages and issue bodies never leave the runner.
 *
 * ── What changed at digest v1, and why it matters ──────────────────────────
 *
 * v0 emitted `signals` — a bag of aggregates about the reporter's OWN account:
 * how many repos, which languages, how many followers. All true, all weak, and
 * all self-selected.
 *
 * v1 adds `observations`: individually-typed facts, the most important of which
 * is CONTRIBUTION TO NOTABLE UPSTREAM PROJECTS. That one is different in kind
 * from everything else here, because merged pull requests into public
 * repositories are PUBLIC — Ravn can go and confirm them without trusting this
 * digest at all. The attestation is not what makes those claims true; it is what
 * makes them worth an API call.
 *
 * ❗The collector states what it SAW. It assigns no scores and draws no
 * conclusions. What an observation is WORTH is a versioned model on Ravn's side,
 * so that changing our mind never costs a reporter a re-run. Anything in this
 * file that starts to look like a weighting belongs over there instead.
 *
 * ❗Notability is decided by notability/notable-projects.txt, which ships at this
 * same commit and is therefore covered by the same attestation. The reporter may
 * nominate additional repositories, and those are marked as their assertion —
 * never as a notable-project claim.
 *
 * ── Where the config comes from, since security-005 ────────────────────────
 *
 * `ravn.config.yml` in the reporter's repo is retired. The config is fetched by
 * `scripts/fetch-config.mjs` over an OIDC-authenticated channel and left on disk
 * for this script to read.
 *
 * ❗Two things then have to be true, or server-delivered config quietly moves
 * "what you share" from the reporter to Ravn's server (D12):
 *
 *   - the fetch step PRINTS the config before anything is collected, and
 *   - this script embeds it in the digest BEFORE hashing.
 *
 * The second is what keeps security-004's promise — that a triager verifying a
 * bundle can see what was withheld — true. Config outside the hashed bytes is
 * config anyone can substitute after the fact.
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { ApiError, forLog, shellQuote } from "./lib/api-error.mjs";
import { collectorFor } from "./lib/collection.mjs";
import { resolveConfig } from "./lib/config.mjs";
import { isNotable, loadNotabilitySet } from "./lib/notability.mjs";

const TOKEN = process.env.RAVN_TOKEN;
const CONFIG_PATH = process.env.RAVN_COLLECTION_CONFIG || "ravn-collection-config.json";

if (!TOKEN) {
  console.error(
    "::error::RAVN_READONLY_TOKEN is not set. Add it as a repository secret: a read-only personal " +
      "access token for your own GitHub account, from https://github.com/settings/personal-access-tokens/new",
  );
  process.exit(1);
}

// ❗Fail if the fetch step did not run. There is no "collect with defaults"
// fallback on purpose: a run that collects against a config nobody delivered
// produces a digest whose `collection_config` is a fiction, and D7's job id
// would be absent from a bundle that otherwise looks complete.
if (!existsSync(CONFIG_PATH)) {
  console.error(
    `No collection config at ${CONFIG_PATH}. This script runs after scripts/fetch-config.mjs, ` +
      "which fetches the config over OIDC and writes it there; aborting.",
  );
  process.exit(1);
}

const response = JSON.parse(readFileSync(CONFIG_PATH, "utf8"));
const collectionConfig = response.config;
const JOB_ID = response.job?.id ?? null;
const githubCollector = collectorFor(collectionConfig, "github");
if (!githubCollector) {
  console.error("The delivered config has no 'github' collector; aborting.");
  process.exit(1);
}
// Per-provider `metadata` is where the reporter's sharing preferences live.
const { cfg, unknown } = resolveConfig(githubCollector.metadata);

// ---------- GitHub API helpers ----------
// The base is overridable so the collector can be exercised end to end against
// a mock; in a real run nothing sets it and it is api.github.com.
const API = process.env.RAVN_GITHUB_API || "https://api.github.com";
const headers = {
  Authorization: `Bearer ${TOKEN}`,
  Accept: "application/vnd.github+json",
  "X-GitHub-Api-Version": "2022-11-28",
};

/** The same call as a command to run by hand. ❗It names the token's variable, never its value. */
function localCommand(path, { body } = {}) {
  const data = body ? ` -d ${shellQuote(body)}` : "";
  return `curl -sS -H "Authorization: Bearer $RAVN_READONLY_TOKEN"${data} ${shellQuote(`${API}${path}`)}`;
}

/** One GitHub call: the parsed body, or an ApiError carrying GitHub's own message. */
async function call(what, path, init = {}) {
  const secrets = [TOKEN];
  const command = localCommand(path, init);
  let res;
  try {
    res = await fetch(`${API}${path}`, { ...init, headers });
  } catch (err) {
    throw new ApiError(`${what} -> no response`, {
      cause: err.cause?.message ?? err.message,
      secrets,
    });
  }
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    throw new ApiError(`${what} -> ${res.status}`, {
      status: res.status,
      said: body?.message,
      secrets,
      command,
      // GitHub answers a rate limit with 403 as well as 429.
      rateLimited:
        res.status === 429 ||
        (res.status === 403 &&
          (res.headers.get("x-ratelimit-remaining") === "0" ||
            res.headers.has("retry-after") ||
            /rate limit/i.test(body?.message ?? ""))),
    });
  }
  if (body === null) throw new ApiError(`${what} -> ${res.status}, not JSON`, { status: res.status });
  return body;
}

const rest = (path) => call(`GET ${path}`, path);

/** `what` names the query in an error: every GraphQL call has the same path. */
async function graphql(what, query, variables = {}) {
  const init = {
    method: "POST",
    body: JSON.stringify({ query: query.replace(/\s+/g, " "), variables }),
  };
  const body = await call(what, "/graphql", init);
  if (body.errors) {
    const errors = [body.errors].flat();
    throw new ApiError(`${what} -> GraphQL error`, {
      status: 200,
      said: errors.map((e) => e?.message).filter(Boolean).join("; "),
      secrets: [TOKEN],
      command: localCommand("/graphql", init),
      rateLimited: errors.some((e) => e?.type === "RATE_LIMITED"),
    });
  }
  return body.data;
}

/** One year of `contributionsCollection`, or a throw: a year with no answer is not a year of zeros. */
async function contributionYear(what, login, year, fields) {
  const data = await graphql(
    what,
    `query($login:String!,$from:DateTime!,$to:DateTime!){
      user(login:$login){ contributionsCollection(from:$from,to:$to){ ${fields} } }
    }`,
    { login, from: `${year}-01-01T00:00:00Z`, to: `${year}-12-31T23:59:59Z` },
  );
  const c = data?.user?.contributionsCollection;
  if (!c) throw new ApiError(`${what} -> no contributions in the response`, { status: 200 });
  return c;
}

/**
 * The kinds of token a person makes for themselves. ❗Nothing else is accepted:
 * `/user` also answers for a token an app was given, and holding one of those
 * doesn't make the account yours.
 */
const PERSONAL_TOKEN = /^(github_pat_|ghp_)/;
const NEW_TOKEN_URL = "https://github.com/settings/personal-access-tokens/new";

/** What to do about a failed GitHub call. Only some failures are about the token. */
function tokenAdvice(err) {
  if (err.rateLimited) {
    return "GitHub is rate-limiting this token. The token itself is fine: wait, then re-run. Limits reset within the hour.";
  }
  if (err.status === 0 || err.status >= 500) {
    return "GitHub is not answering properly. Your token is not the problem: re-run later. Status: https://www.githubstatus.com";
  }
  if (err.status === 401) {
    return (
      "GitHub does not accept this token: it is mistyped, expired or revoked. Create a new one at\n" +
      `  ${NEW_TOKEN_URL} and update the RAVN_READONLY_TOKEN repository secret.`
    );
  }
  if (err.status === 403) {
    return (
      "GitHub knows this token but refused the request. Check the token's permissions, and whether your\n" +
      "  account or organization restricts personal access tokens: https://github.com/settings/tokens"
    );
  }
  return "This is not a response the collector expects. Re-run, and report it if it happens again.";
}

/**
 * The account RAVN_READONLY_TOKEN belongs to: the digest's subject.
 *
 * ❗`/user` is the only source, and there is no fallback. If GitHub does not say
 * whose token this is, the run stops and writes no digest.
 */
async function tokenAccount() {
  if (!PERSONAL_TOKEN.test(TOKEN)) {
    console.error(
      "::error::RAVN_READONLY_TOKEN is not a personal access token (github_pat_… or ghp_…). No digest was written.",
    );
    console.error(`  Create one for your own account at ${NEW_TOKEN_URL} and update the repository secret.`);
    process.exit(1);
  }
  let user;
  try {
    user = await rest("/user");
  } catch (err) {
    console.error(
      `::error::GitHub did not say which account RAVN_READONLY_TOKEN belongs to (${err.message}). ` +
        "No digest was written.",
    );
    if (err.detail) console.error(`  GitHub said: ${err.detail}`);
    console.error(`  ${tokenAdvice(err)}`);
    if (err.held) console.error(`  ${err.held}`);
    process.exit(1);
  }
  if (!user?.login || !user?.id) {
    console.error("::error::GitHub's /user response names no account. No digest was written.");
    process.exit(1);
  }
  return user;
}

// ---------- collection ----------
async function main() {
  const user = await tokenAccount();
  const login = user.login;
  const notability = loadNotabilitySet();
  const warnings = [];
  if (unknown.length) {
    warnings.push(
      `config keys this collector version does not know, ignored: ${unknown.join(", ")}`,
    );
  }
  if (notability.missing) warnings.push("notability list not found; upstream matching skipped");

  const digest = {
    schema: "ravn.profile-digest/v1",
    // ❗D7 — the job id is a TOP-LEVEL digest field, written before the file is
    // hashed and therefore covered by the signature. It is the nonce: bundles
    // are bearer artifacts, and a genuine untampered digest belonging to Alice
    // verifies perfectly when uploaded by Bob. Carrying it in the envelope or an
    // artifact sidecar instead would make it strippable, and D7 would buy
    // nothing. Stamped from day one even though enforcement is deferred —
    // provenance cannot be backfilled.
    job_id: JOB_ID,
    subject: {
      source: "github",
      github_login: login,
      github_id: user.id,
      // ❗The STABLE id, named the way Ravn's verifier reads it. A login is
      // renameable and recyclable; binding evidence to one binds it to a
      // spelling somebody else can later hold.
      external_id: user.id,
    },
    generated_at: new Date().toISOString(),
    // ❗D12 — the config Ravn delivered, verbatim, inside the hashed bytes. The
    // reporter no longer holds a file they can point at, so this IS the record
    // of what they agreed to: printed to the run log before collection, signed
    // here, and readable by anyone verifying the bundle.
    collection_config: collectionConfig,
    // The RESOLVED sharing preferences — the delivered metadata merged over this
    // collector version's defaults. Kept distinct from `collection_config`
    // because they answer different questions: what Ravn asked for, versus what
    // this collector version actually did with it. An absent key resolves to the
    // conservative default, and the difference is visible only here.
    redaction: cfg,
    notability: { set: notability.id, sha256: notability.sha256 },
    /**
     * Every account this run actually observed, `subject` included.
     *
     * ❗`subject` stays exactly what it was — the GitHub account the OIDC
     * identity and the collection job belong to. It is NOT a list, and widening
     * it would change what the job binds to. This is the additive answer to a
     * different question: "whose facts are in here", which used to have only one
     * possible answer and now does not.
     */
    collected_from: [
      { source: "github", external_id: user.id, handle: login, schema: "ravn.profile-digest/v1" },
    ],
    observations: [],
    assertions: [],
    // v0's shape, still emitted so anything reading the old format keeps working.
    signals: {},
    warnings,
    // Observations this run tried to make and could not, with the reason. An
    // absent fact is otherwise indistinguishable from one switched off.
    unavailable: [],
  };

  const observe = (type, subject, payload) =>
    digest.observations.push({ type, subject: String(subject ?? ""), payload });

  /** A failure in the run log: GitHub's own reason if it can be shown, and what to do. */
  const logFailure = (what, err) => {
    console.log(`::warning::${what} (${forLog(err)})`);
    console.log(`  ${tokenAdvice(err)}`);
    if (err.held) console.log(`  ${err.held}`);
  };

  /**
   * Leave facts out because a call failed, and say so in the run log, the digest
   * and the summary. ❗A failure never becomes a zero, an empty list or a silent
   * gap, and only the log ever carries GitHub's own message.
   */
  const leaveOut = (observations, what, err, subject) => {
    logFailure(what, err);
    warnings.push(`${what} (${err.message})`);
    digest.unavailable.push({
      observations,
      ...(subject == null ? {} : { subject: String(subject) }),
      reason: err.message,
    });
  };

  // ── account standing
  if (cfg.share_account_age) {
    const account = {
      created_at: user.created_at,
      account_age_days: Math.floor((Date.now() - new Date(user.created_at).getTime()) / 86_400_000),
      followers: user.followers,
      public_repos: user.public_repos,
    };
    digest.signals.account = account;
    observe("github.account", "", account);
  }

  const thisYear = new Date().getUTCFullYear();
  const createdYear = new Date(user.created_at).getUTCFullYear();
  const lookback = Math.max(1, Math.min(10, Number(cfg.lookback_years) || 5));
  const startYear = Math.max(createdYear, thisYear - lookback);

  // ── yearly contribution totals
  if (cfg.share_contribution_totals) {
    const years = [];
    for (let y = startYear; y <= thisYear; y++) {
      let c;
      try {
        c = await contributionYear(
          `contribution totals ${y}`,
          login,
          y,
          `totalCommitContributions
           totalPullRequestContributions
           totalPullRequestReviewContributions
           totalIssueContributions
           restrictedContributionsCount`,
        );
      } catch (err) {
        leaveOut(["github.contribution_year"], `contribution totals for ${y} not recorded`, err, y);
        continue;
      }
      const row = {
        year: y,
        commits: c.totalCommitContributions,
        prs: c.totalPullRequestContributions,
        reviews: c.totalPullRequestReviewContributions,
        issues: c.totalIssueContributions,
        // "restricted" = private contributions GitHub already aggregates
        private_contributions: c.restrictedContributionsCount,
      };
      years.push(row);
      observe("github.contribution_year", y, row);
    }
    // Every year failed: no list at all, since an empty one reads as no activity.
    if (years.length) digest.signals.contributions_by_year = years;
  }

  // ── ❗upstream contributions: the strongest thing in this file, and the only
  //    one Ravn can confirm without trusting the digest.
  if (cfg.share_upstream_contributions && !notability.missing) {
    const nominated = new Set(
      (cfg.nominate_repos ?? [])
        .map((r) => String(r ?? "").trim().toLowerCase())
        .filter((r) => /^[a-z0-9._-]+\/[a-z0-9._-]+$/.test(r)),
    );
    const { seen: candidates, failed } = await upstreamCandidates(login, startYear, thisYear);
    for (const { year, err } of failed) {
      leaveOut(
        ["github.upstream_contribution"],
        `upstream contributions in ${year} could not be read; per-project commits, opened PRs and years not recorded`,
        err,
      );
    }
    // The per-project numbers span the whole window, so one missing year makes
    // every one of them too low. The merged count is a search of its own.
    const windowed = (value) => (failed.length ? null : value);

    let emitted = 0;
    let complete = failed.length === 0;
    for (const [nameWithOwner, seen] of candidates) {
      const key = nameWithOwner.toLowerCase();
      const notable = isNotable(notability, key);
      const isNominated = nominated.has(key);
      // ❗Public only, and on a list only. A private repository never appears
      // here even by name, and an arbitrary public one does not either — this
      // cannot be turned into a directory of what the reporter works on.
      if (seen.isPrivate) continue;
      if (!notable && !isNominated) continue;
      if (emitted >= 100) {
        warnings.push("upstream observation cap (100) reached");
        break;
      }

      let merged;
      try {
        merged = await mergedPrCount(key, login);
      } catch (err) {
        complete = false;
        leaveOut(["github.upstream_contribution"], `contributions to ${key} not recorded`, err, key);
        continue;
      }
      if (merged === 0 && seen.commits === 0) continue;

      observe("github.upstream_contribution", key, {
        merged_prs: merged,
        prs_opened: windowed(seen.prs),
        commits: windowed(seen.commits),
        first_year: windowed(seen.firstYear),
        last_year: windowed(seen.lastYear),
        stars: seen.stars,
        // ❗The distinction the whole design turns on. `notable` means the
        // project is on Ravn's published, attested list. `nominated` means the
        // reporter asked for it — carried, and never conflated with the former.
        notable,
        nominated: isNominated,
        notability_set: notability.id,
      });
      emitted += 1;
    }
    // A count with something missing from it is not the count.
    if (complete) digest.signals.upstream_contributions = emitted;
  }

  // ── repos, languages, orgs, security signal (v0 parity, now also observed)
  //
  // ❗A listing that FAILED is not a listing that came back EMPTY (#32). Both
  //   used to be `[]`, so a 403 from `/user/repos` signed "0 public repos, no
  //   languages" into a digest as fact. Now a failed public listing records
  //   nothing about repos at all — the facts are absent, the status code is in
  //   the run log and in `warnings` — and a failed private count is `null`.
  let pub = null;
  try {
    pub = await publicRepos(login);
  } catch (err) {
    leaveOut(
      REPO_FACTS,
      "public repo listing failed; repos, languages and security signal not recorded",
      err,
    );
  }

  if (pub) {
    const repoStats = {
      public_count: pub.length,
      public_original_count: pub.filter((r) => !r.fork).length,
    };
    if (cfg.share_private_repo_count) {
      try {
        repoStats.private_count = await privateRepoCount();
      } catch (err) {
        // Unknown, said as unknown: never a 0 the token simply could not see.
        logFailure("private repo count unavailable", err);
        warnings.push(`private repo count unavailable (${err.message})`);
        repoStats.private_count = null;
      }
    }
    digest.signals.repos = repoStats;
    observe("github.repos", "", repoStats);

    if (cfg.share_public_repo_names) {
      const top = pub
        .filter((r) => !r.fork)
        .sort((a, b) => new Date(b.pushed_at) - new Date(a.pushed_at))
        .slice(0, 10)
        .map((r) => ({ name: r.full_name, stars: r.stargazers_count, language: r.language }));
      digest.signals.repos.top_public = top;
      for (const r of top) observe("github.own_repo", r.name, r);
    }

    // ❗Public repositories only, whatever the private-count preference says:
    //   a language fact is one anybody can re-check against the public repos.
    //   `scope: "public"` says so ON the fact (ravn-platform#1033): before
    //   10e4204 the breakdown could include private repos when the private
    //   count was shared, and a reader of a stored fact cannot tell the
    //   collector versions apart without it.
    if (cfg.share_language_breakdown) {
      const langTotals = {};
      for (const r of pub) {
        if (r.language) langTotals[r.language] = (langTotals[r.language] || 0) + 1;
      }
      const sorted = Object.fromEntries(
        Object.entries(langTotals)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 8),
      );
      digest.signals.languages = sorted;
      for (const [lang, count] of Object.entries(sorted)) {
        observe("github.language", lang, { repos: count, scope: "public" });
      }
    }

    // Cheap "security-adjacent" heuristic over PUBLIC repos only: topic/name
    // match. A triager reads this as a hint, not a verdict.
    if (cfg.share_security_signal) {
      const KEYWORDS = /secur|vuln|cve|exploit|fuzz|sbom|vex|psirt|advisor/i;
      const count = pub.filter(
        (r) => KEYWORDS.test(r.name) || (r.topics || []).some((t) => KEYWORDS.test(t)),
      ).length;
      digest.signals.security_adjacent_public_repos = count;
      observe("github.security_signal", "", { count });
    }
  }

  if (cfg.share_org_memberships) {
    try {
      const path = `/users/${login}/orgs`;
      const orgs = await rest(path);
      if (!Array.isArray(orgs)) throw new ApiError(`GET ${path} -> not a list`, { status: 200 });
      const logins = orgs.map((o) => o.login);
      digest.signals.public_orgs = logins;
      for (const l of logins) observe("github.org", l, { login: l });
    } catch (err) {
      leaveOut(["github.org"], "organization memberships not recorded", err);
    }
  }

  // ── ❗the reporter's own pointers. They ride inside the signed digest, which
  //    makes them tamper-evident and non-repudiable — but they are TYPED as
  //    assertions end to end, so being inside a signed envelope never makes them
  //    verified. Ravn carries them at the DISCLOSED trust class and labels them
  //    as the reporter's words wherever they appear.
  for (const a of cfg.assertions ?? []) {
    if (!a || typeof a !== "object") continue;
    const pointer = String(a.pointer ?? "").trim();
    if (!pointer) continue;
    digest.assertions.push({
      kind: String(a.kind ?? "other")
        .trim()
        .slice(0, 40),
      pointer: pointer.slice(0, 200),
      label: a.label ? String(a.label).slice(0, 200) : null,
    });
  }

  /*
   * ── fold in any other collector's fragment ──────────────────────────────
   *
   * ❗ONE digest, one signature, one job. The HackerOne collector runs before
   * this script and leaves `hackerone-digest.json`; folding it in HERE, before
   * the file is written, is what puts it inside the bytes that get hashed and
   * attested. Anything carried beside `profile-digest.json` is not signed, and
   * an unsigned fragment is not evidence.
   *
   * ❗Its observations already name their own account. They are appended
   * verbatim — this file does not re-attribute them, does not merge them into a
   * GitHub section, and does not interpret them. Ravn records each against the
   * account the observation names.
   */
  for (const fragment of readFragments(warnings)) {
    digest.observations.push(...fragment.observations);
    digest.collected_from.push({
      source: fragment.account.source,
      external_id: fragment.account.external_id,
      handle: fragment.account.handle ?? null,
      schema: fragment.schema,
      generated_at: fragment.generated_at,
      // The other collector's preferences, carried so a triager verifying this
      // bundle sees what THAT collector was allowed to look at too.
      redaction: fragment.redaction ?? null,
      observations: fragment.observations.length,
    });
    for (const w of fragment.warnings ?? []) warnings.push(`${fragment.account.source}: ${w}`);
  }

  writeFileSync("profile-digest.json", JSON.stringify(digest, null, 2));
  writeFileSync("profile-summary.md", summarize(digest));
  console.log(
    `Digest v1 written: ${digest.observations.length} observations, ` +
      `${digest.assertions.length} assertions, notability set ${notability.id}, ` +
      `job ${JOB_ID ?? "(none)"}.`,
  );
  if (digest.collected_from.length > 1) {
    console.log(
      `  accounts: ${digest.collected_from.map((a) => `${a.source}:${a.handle ?? a.external_id}`).join(", ")}`,
    );
  }
  for (const w of warnings) console.log(`  note: ${w}`);
}

/**
 * Repositories this account actually contributed to, including ones it does not
 * own.
 *
 * ❗`contributionsCollection` is the API that makes upstream work visible at all.
 * `/user/repos` only ever shows repositories you own or are a member of — which
 * is exactly why v0 could not see a single upstream contribution, and why the
 * strongest available signal was missing rather than weak. Capped at one year
 * per query by GitHub, hence the loop.
 *
 * Years that could not be read come back in `failed`, for the caller to report.
 */
async function upstreamCandidates(login, startYear, endYear) {
  const seen = new Map();
  const failed = [];
  const note = (repo, field, count, year) => {
    if (!repo?.nameWithOwner) return;
    const key = repo.nameWithOwner;
    const cur = seen.get(key) ?? {
      prs: 0,
      commits: 0,
      stars: repo.stargazerCount ?? 0,
      isPrivate: !!repo.isPrivate,
      firstYear: year,
      lastYear: year,
    };
    cur[field] += count;
    cur.firstYear = Math.min(cur.firstYear, year);
    cur.lastYear = Math.max(cur.lastYear, year);
    seen.set(key, cur);
  };

  for (let y = startYear; y <= endYear; y++) {
    let c;
    try {
      c = await contributionYear(
        `upstream contributions ${y}`,
        login,
        y,
        `pullRequestContributionsByRepository(maxRepositories:100){
           repository{nameWithOwner isPrivate stargazerCount}
           contributions{totalCount}
         }
         commitContributionsByRepository(maxRepositories:100){
           repository{nameWithOwner isPrivate stargazerCount}
           contributions{totalCount}
         }`,
      );
    } catch (err) {
      failed.push({ year: y, err });
      continue;
    }
    for (const e of c.pullRequestContributionsByRepository ?? []) {
      note(e.repository, "prs", e.contributions?.totalCount ?? 0, y);
    }
    for (const e of c.commitContributionsByRepository ?? []) {
      note(e.repository, "commits", e.contributions?.totalCount ?? 0, y);
    }
  }
  return { seen, failed };
}

/**
 * Merged PRs by this account into this repository.
 *
 * ❗The number Ravn re-checks, so it is the number worth collecting. An
 * opened-PR count is not the same claim: anyone can open a pull request, and
 * "merged" is the word that means a maintainer agreed.
 *
 * ❗Throws when the search fails. "Could not count" is not "none merged".
 */
async function mergedPrCount(nameWithOwner, login) {
  const what = `merged PR search for ${nameWithOwner}`;
  const data = await graphql(
    what,
    `query($q:String!){ search(query:$q, type:ISSUE, first:1){ issueCount } }`,
    { q: `repo:${nameWithOwner} author:${login} is:pr is:merged` },
  );
  const count = data?.search?.issueCount;
  if (!Number.isInteger(count)) throw new ApiError(`${what} -> no count in the response`, { status: 200 });
  return count;
}

/** Observation types that come from the public repo listing. */
const REPO_FACTS = ["github.repos", "github.own_repo", "github.language", "github.security_signal"];
const MAX_PAGES = 50;

/**
 * Every page of a listing, or a throw. ❗No `.catch(() => [])` here: an error
 * that becomes an empty page becomes "0 repos" in a signed digest (#32).
 */
async function listAll(path, what) {
  const out = [];
  for (let page = 1; page <= MAX_PAGES; page++) {
    const batch = await rest(`${path}&per_page=100&page=${page}`);
    if (!Array.isArray(batch)) throw new Error(`GET ${path} -> not a list`);
    out.push(...batch);
    if (batch.length < 100) return out;
  }
  throw new Error(`${what}: more than ${MAX_PAGES * 100} repositories, count would be a floor`);
}

/**
 * The account's own PUBLIC repositories. `/users/{login}/repos` needs no token
 * scope at all, so neither a fine-grained token without Metadata nor a classic
 * one without `repo` can make it come back short.
 */
const publicRepos = (login) =>
  listAll(`/users/${encodeURIComponent(login)}/repos?type=owner`, "public repo listing");

/** Private repositories the token can see: a count, never names. Throws if it cannot look. */
async function privateRepoCount() {
  const repos = await listAll(
    "/user/repos?visibility=private&affiliation=owner,collaborator,organization_member",
    "private repo listing",
  );
  return repos.filter((r) => r.private).length;
}

function summarize(d) {
  const s = d.signals;
  const lines = [
    `# Ravn Profile Digest — ${d.subject.github_login}`,
    ``,
    `Generated: ${d.generated_at}`,
    `Schema: ${d.schema} · notability set: ${d.notability.set}`,
    ...(d.job_id ? [`Collection job: ${d.job_id}`] : []),
    ``,
  ];

  const upstream = d.observations.filter((o) => o.type === "github.upstream_contribution");
  const notable = upstream.filter((o) => o.payload.notable);
  if (notable.length) {
    lines.push(`## Upstream contributions (${notable.length} notable projects)`, ``);
    for (const o of notable
      .slice()
      .sort((a, b) => b.payload.merged_prs - a.payload.merged_prs)
      .slice(0, 20)) {
      lines.push(
        `- **${o.subject}** — ${o.payload.merged_prs} merged PRs, ${o.payload.commits ?? "unknown"} commits`,
      );
    }
    lines.push(``);
  }
  const nominated = upstream.filter((o) => !o.payload.notable && o.payload.nominated);
  if (nominated.length) {
    lines.push(`## Nominated by you (not on Ravn's notability list)`, ``);
    for (const o of nominated) lines.push(`- ${o.subject} — ${o.payload.merged_prs} merged PRs`);
    lines.push(``);
  }

  lines.push(`## Account`, ``);
  if (s.account) {
    lines.push(
      `- Account age: ${s.account.account_age_days} days (${s.account.followers} followers)`,
    );
  }
  if (s.repos) {
    lines.push(
      `- Public repos: ${s.repos.public_count} (${s.repos.public_original_count} original)` +
        ("private_count" in s.repos ? `, private: ${s.repos.private_count ?? "unknown"}` : ""),
    );
  }
  if (s.contributions_by_year) {
    const total = s.contributions_by_year.reduce((n, y) => n + y.commits + y.prs, 0);
    lines.push(`- ${total} commits+PRs across ${s.contributions_by_year.length} years`);
  }
  if (s.languages) lines.push(`- Top languages: ${Object.keys(s.languages).join(", ")}`);
  if (s.security_adjacent_public_repos != null) {
    lines.push(`- Security-adjacent public repos: ${s.security_adjacent_public_repos}`);
  }

  if (d.assertions.length) {
    lines.push(``, `## Your own assertions (Ravn has not verified these)`, ``);
    for (const a of d.assertions) lines.push(`- ${a.label ?? a.pointer} — ${a.pointer}`);
  }
  if (d.warnings?.length) {
    lines.push(``, `## Notes`, ``);
    for (const w of d.warnings) lines.push(`- ${w}`);
  }
  return `${lines.join("\n")}\n`;
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

/**
 * Fragments written by the other collectors in this run.
 *
 * ❗Absent is NORMAL, not an error: a config that asks only for `github` leaves
 * no fragment, and that is the overwhelmingly common case. A fragment that is
 * present but unreadable IS worth saying out loud — it means a collector ran,
 * believed it produced something, and its output is being dropped.
 */
function readFragments(warnings) {
  const out = [];
  for (const path of ["hackerone-digest.json"]) {
    if (!existsSync(path)) continue;
    try {
      const parsed = JSON.parse(readFileSync(path, "utf8"));
      if (!parsed?.account?.source || !Array.isArray(parsed.observations)) {
        warnings.push(`${path} is not a recognisable collector fragment; ignored`);
        continue;
      }
      out.push(parsed);
    } catch (err) {
      warnings.push(`${path} could not be read (${err.message}); ignored`);
    }
  }
  return out;
}
