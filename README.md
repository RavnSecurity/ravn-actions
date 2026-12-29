# ravn-actions

Ravn's reporter-profile collector: a reusable GitHub Actions workflow that runs in a
reporter's OWN repo, aggregates their GitHub track record into a small privacy-scoped digest,
signs it via GitHub's attestations API, and hands back a bundle anyone can verify without
trusting Ravn's servers.

**The collector states what it SAW. It assigns no scores and draws no conclusions.** What an
observation is worth is decided by a versioned model on Ravn's side, so changing our mind about
weighting never costs a reporter a re-run. If something in here starts to look like a weighting,
it belongs over there instead.

Part of the attested reporter-profile pipeline (RavnSecurity/ravn-platform#133 / #137). The
digest is informational context for triagers — verified as untampered and weighed by humans,
not a score.

## The trust story

Three links, each independently checkable:

1. **The workflow identity cannot be forged.** Reporters call
   `.github/workflows/collect-profile.yml` as a REUSABLE WORKFLOW
   (`uses: RavnSecurity/ravn-actions/.github/workflows/collect-profile.yml@<sha>`). The OIDC
   token GitHub mints for that job carries a `job_workflow_ref` claim naming this file at
   that exact SHA, and `actions/attest-build-provenance` bakes it into the Sigstore signing
   certificate. A composite action would not appear in OIDC claims — the caller could swap
   its body and the provenance would look identical. With a reusable workflow, the signed
   claim says which collector version ran, regardless of anything else in the caller's repo.
2. **The collector code rides the same SHA as the claim.** Before anything is checked out,
   the workflow mints an OIDC token, reads the `job_workflow_sha` claim out of its payload,
   and checks its own scripts out at *that* commit — the attested workflow commit — so the
   code that produced the digest and the version the claim names cannot diverge (the
   script-pin gap, ravn-platform#133). It then asserts the checked-out `HEAD` is that commit
   and prints both, because "checkout quietly resolved the ref to something else" is the
   precise failure this link is here to prevent.

   ❗**This did not hold before [#8](https://github.com/RavnSecurity/ravn-actions/issues/8),
   and every collector SHA approved before it is affected.** The step read
   `${{ github.job_workflow_sha }}`, and that context value is *empty* inside a reusable
   workflow — measured, not inferred. `actions/checkout` treats an empty `ref` as "give me
   the default branch", so the claim named collector SHA *X* while the code that ran was
   whatever `main` held. It failed open and it failed silently: the run went green. The OIDC
   token is the only place the value is actually populated, which is why it is now read from
   there, and why an empty, missing or malformed claim **aborts the run** rather than falling
   through to a branch.

   The token is decoded, not signature-verified, and that is deliberate: GitHub minted it for
   this job seconds earlier, and Ravn re-verifies the same claim server-side on ingest — so a
   tampered value is refused there rather than yielding a trusted digest.
3. **Approved versions are published.** [`approved-workflow-shas.txt`](approved-workflow-shas.txt)
   lists every collector commit Ravn trusts (append-only, `#` comments, revocation lane TBD
   ravn-platform#137). Verifiers check the certificate's Build Signer Digest
   (`job_workflow_sha`) against it. Ravn's control plane re-runs the whole verification
   server-side on upload.

The same OIDC token is what authenticates the config fetch below. That is why the fetch is a
step in **this** workflow and not in the caller's: a fetch in the caller's workflow presents a
token naming the caller's own file, which is self-referential and proves nothing (ADR
security-005 D13).

## Where the config comes from

`ravn.config.yml` in the reporter's repository is **retired** (ADR security-005 §4). The
collector now asks Ravn for its config at the start of every run:

1. It mints a GitHub OIDC token with Ravn's audience (`https://ravnsecurity.io`) and POSTs it
   to `<ravn-base-url>/attestations/config`. There is no request body — owner, repo, actor,
   event and runner all arrive in the verified claims, and a body would be unauthenticated
   input duplicating what the token already proves.
2. Ravn answers with `{ job: { id, expiresAt }, config }`, or refuses with a code and a
   deeplink (`no-binding`, `job-locked`, `job-expired`, `repo-mismatch`,
   `event-not-dispatch`, `invalid-token`, `missing-token`). **A refusal stops the run
   before anything is collected**, printing the code and the page that fixes it.

   `attestation_paused` (off for everyone), `attestation_blocked` (off for this person) and
   `attestation_unavailable` (Ravn couldn't check yet) are Ravn's attestation gate, not a
   fault in the reporter's repo, and their copy says so: none ever reads as *not approved*.
   Paused and blocked can't be fixed by the reporter, so they print **Contact support**:
   the address Ravn sends (`support`, or a `mailto:` link), the code to quote, and the
   subject the portal's template uses (`[Ravn] Attestation — <code>`). Unavailable says try
   again in a minute. ❗None of the three prints Ravn's `message`: it may carry staff's
   reason, and reasons stay internal.
   ❗The address is Ravn's setting and is never written in here: changing it must not cost a
   collector release.

   ❗The deeplink field is **`help`** — that is what svc-reputation sends, and it is now
   the name to write down. ADR security-005 §4 requires a deeplink but never named the
   field, so the two halves picked different ones and every refusal in prod dropped its
   link for weeks with both test suites green (#11). The collector also accepts `link`
   and `url`, in that order of preference, because widening the reader is the change
   that does not need a re-approval. It is tolerance, not a second contract.
3. Required secrets are checked in **preflight**, so a missing one fails naming itself rather
   than turning up as a thin digest an hour later. `RAVN_READONLY_TOKEN` is always required.

`ravn-base-url` must be one of the URLs in
[`scripts/lib/base-url.mjs`](scripts/lib/base-url.mjs), which ships at the attested SHA. Any
other value stops the run before a token is minted, and a redirect from the config endpoint is
not followed.

❗**The token is a channel credential, not an identity.** It proves which repository, workflow
and commit are executing. Who the reporter *is* still comes from the account behind
`RAVN_READONLY_TOKEN` — the PAT they mint, that Ravn never holds. GitHub's `/user` names that
account, and if it doesn't answer, the run stops with no digest. Only personal access tokens
(`github_pat_`, `ghp_`) are accepted: `/user` also answers for a token an app was given.

❗**You still see what you agreed to share, and so does a triager.** Server-delivered config
would otherwise move "what you share" from the reporter to Ravn's server. Two things prevent
that, and neither is optional (D12): the config is **printed verbatim to the run log before
anything is collected**, while the run can still be cancelled; and it is **embedded in
`profile-digest.json` before the file is hashed**, so it is covered by the signature.

### Generating a profile

**Start in the Ravn portal's *Sources* flow**, from your profile at
[`/app/profile`](https://apps.ravnsecurity.io/app/profile). It forks
[`ravn-collector`](https://github.com/RavnSecurity/ravn-collector) for you — the one repository
reporters run, a single workflow that calls this collector pinned at an approved SHA — registers
the collection, and tells you which secrets the sources you picked need. You can also fork
`ravn-collector` by hand and follow its README; the config still comes from the portal.

❗**`ravn-profile-template` is not the way in.** It documents the `ravn.config.yml` that
security-005 §4 retires, and a run from it is refused. Point anyone who finds it at
`ravn-collector`.

❗**`scripts/get-ravn-profile.sh` no longer collects anything.** It drove the
`ravn-profile-template` + `ravn.config.yml` flow that security-005 §4 retires, and under the OIDC
flow described above a run it started would be refused `no-binding` before collecting a thing —
because a collection now exists only once a reporter has registered one. The script is kept as a
one-screen redirect rather than deleted: the URL is in blog posts and bookmarks nobody can edit,
and a 404 reads as "Ravn is broken" where a sentence reads as "it moved".

❗A script that runs, goes green, and produces a guaranteed refusal is worse than one that is
gone. It spends the reporter's time and then blames the platform.

## What gets collected (`ravn.profile-digest/v1`)

The digest carries `observations` — individually typed facts — alongside the `signals` object v0
emitted, which is still produced so anything reading the old shape keeps working.

Two fields ride at the top level, and both are written **before the file is hashed** — which is
the only placement worth anything, since `attest-build-provenance` signs the SHA-256 of
`profile-digest.json` and anything beside that file is strippable:

- `collection_config` — the config Ravn delivered, verbatim, alongside the `redaction` object
  holding the sharing preferences this collector version actually resolved from it. What Ravn
  asked for and what the collector did with it are different questions, so they are different
  fields.
- `job_id` — the collection job this run was issued (D7). Bundles are bearer artifacts: a
  genuine, untampered digest belonging to Alice verifies perfectly when uploaded by Bob. The
  job id is the nonce that keeps "which job produced this?" answerable, and it is stamped from
  day one because provenance cannot be backfilled.

The schema stays `v1`: both are additive optional fields, and the extractor ignores keys it
does not know.

**The strongest thing in it is upstream contribution.** `github.upstream_contribution` records
merged pull requests into projects on Ravn's published notability list. That observation is
different in kind from everything else here, because **merged PRs into public repositories are
public**: Ravn re-checks them server-side and does not have to trust the digest at all. The
attestation is not what makes those claims true — it is what makes them worth an API call.

v0 could not see upstream work at all. It read `/user/repos`, which only ever returns
repositories you own or are a member of; the strongest available signal was missing rather than
weak. v1 uses `contributionsCollection`, which is the API that makes contributions to other
people's projects visible.

**A failed listing is never an empty one** ([#32](https://github.com/RavnSecurity/ravn-actions/issues/32)).
`github.repos`, `github.language`, `github.own_repo` and `github.security_signal` come from the
account's own public repos, listed through `/users/{login}/repos` — which needs no token scope,
so a fine-grained token without Metadata cannot make it come back short. The language breakdown
counts those public repos only, and each `github.language` observation says so with
`scope: "public"` ([ravn-platform#1033](https://github.com/RavnSecurity/ravn-platform/issues/1033)). `/user/repos` is called only for `private_count`, and only when
the reporter shares it; if it fails, `private_count` is `null` (unknown), never `0`. If the
public listing itself fails, none of those observations is recorded: the reason, with its HTTP
status, goes to the run log, to `warnings`, and to a top-level `unavailable` list. Before this,
any error from `/user/repos` was signed as "0 public repos, no languages".

**The same goes for every other GitHub call.** What failed is left out, and listed in the run
log, `warnings`, `unavailable` and `profile-summary.md`:

| what failed | what the digest says |
| --- | --- |
| merged-PR search for a project | no `github.upstream_contribution` for that project |
| upstream contributions for a year | `prs_opened`, `commits`, `first_year` and `last_year` are `null` on every project: they span the window, so they would be too low. `merged_prs` has its own search and stays |
| contribution totals for a year | no `github.contribution_year` for that year |
| organization lookup | no `github.org` |

❗**An API's own error message is printed only in a private repository's run log**, and withheld
there too if it holds a credential. A public repository's log is public, and the message can name
things that aren't. So a public run, or one whose visibility GitHub doesn't state, prints the
status, what to do about it, and the command that shows the full message locally. The digest and
summary only ever carry the call and its status.

### HackerOne: what you have FOUND

The GitHub collector answers "what has this person built". The HackerOne collector answers
"what has this person **found**", which is the question a PSIRT team is actually asking when a
report lands. They are different signals and neither substitutes for the other.

It runs in the same job, before the GitHub collector, and writes `hackerone-digest.json` — a
fragment `collect.mjs` folds into `profile-digest.json` **before hashing**. One run, one
signature, one job: a second bundle would mean a second collection job, a second attestation
and a second upload for what is one act.

**Two secrets, and the variable name is a trap.** This collector calls HackerOne's **hacker
API** (`api.hackerone.com/v1/hackers/me/…`), which is HTTP Basic over `username:token` — so
`H1_API_IDENTIFIER` is your **HackerOne username**, the handle you log in with. Issue or
re-issue the token at [hackerone.com/settings/api_token/edit](https://hackerone.com/settings/api_token/edit).

❗**This documentation said the opposite until 2026-09-01**, and the opposite is true one API
over: HackerOne's **customer/program** API is Basic over `token-name:token`, which is what
`adapter-hackerone` uses in ravn-platform and where "not your handle" is exactly right. That
note was borrowed onto the hacker-API path, so every reporter was told to enter the one value
guaranteed to 401 — in the same breath as the explanation of their 401.

❗The variable keeps the name `H1_API_IDENTIFIER`. Renaming it would invalidate every approved
collector SHA and change the config schema and both provider registries, so the name stays and
the prose carries the truth.

❗**`collect-profile.yml`'s own `H1_API_IDENTIFIER` description, and the missing-secret message
in `collect-hackerone.mjs`, carried the old sentence until [#26](https://github.com/RavnSecurity/ravn-actions/issues/26).** They were left alone on
2026-09-01 because a collector change needs a new approved SHA; this change touches collector code
anyway, so both were corrected there. Until a SHA from after it is approved and callers' pins
are bumped, a run still prints the old wording from the SHA it is pinned to.

| secret | what it is |
| --- | --- |
| `H1_API_IDENTIFIER` | Your HackerOne **username** — the handle you log in with |
| `H1_API_TOKEN` | The token's value. [Create one](https://hackerone.com/settings/api_token/edit) |

❗`H1_API_IDENTIFIER` is your **username**, not the name you gave the token. That sentence, and
the row above, are worded exactly as in
[ravn-collector's README](https://github.com/RavnSecurity/ravn-collector#use-it), the workflow's
input description and the collector's own error messages. This value has been documented wrong
once already; one wording everywhere is what keeps a fix from being half-applied.

Neither ever reaches Ravn. Both are read inside your own runner.

**Identity comes from the API, never from the credential.** Because the username is a value
you typed, it proves nothing about who you are — so the collector asks
[`GET /hackers/me`](https://api.hackerone.com/hacker-resources/#profile-get-profile), HackerOne's
own-profile endpoint. It doesn't use the `reporter` on your reports: HackerOne doesn't say whether
a report you only collaborated on is listed too, and that one would name somebody else. If the
profile names no account, the collector **refuses** rather than falling back to a handle you
typed. It also refuses if a report gives your username a different id from your profile's.

What is collected, all of it opt-out-able and two of them opt-in only:

| preference | default | what leaves the runner |
| --- | --- | --- |
| `share_report_counts` | on | totals and counts by state. No titles, no targets, no bodies |
| `share_programs` | on | program handles you have reported to, with counts |
| `share_severity_breakdown` | on | how many reports at each rating |
| `share_disclosed_reports` | on | reports HackerOne has **already published** |
| `share_cve_credits` | on | CVE ids credited to your reports |
| `share_report_titles` | **off** | titles of reports that are NOT disclosed |
| `share_bounty_totals` | **off** | one aggregate figure — never per-program |

The two `off` defaults are the ones that matter. The title of an undisclosed report can
describe a live, unfixed vulnerability in somebody else's product; that is not yours to share
by default, and a checkbox pre-ticked on your behalf is not consent.

The two strongest are `share_disclosed_reports` and `share_cve_credits`, for the same reason
upstream contribution is strongest on the GitHub side: **the underlying facts are already
public**, so Ravn can confirm them without trusting the digest at all.

Every HackerOne observation names its own account, and Ravn records it against **that** account
rather than against the GitHub identity the run's OIDC token belongs to. Attributing it to the
GitHub account would put "resolved 40 reports on HackerOne" on a GitHub profile — wrong on its
face, and wrong in a way that survives every later merge.

### Notability is not the reporter's call

[`notability/notable-projects.txt`](notability/notable-projects.txt) decides what counts as a
notable project, and it **ships in this repository at the same commit the collector is pinned
to** — so the attested `job_workflow_sha` covers the list as well as the code. A fork with a
padded list produces a different SHA and fails verification, exactly as a modified collector
does. It is deliberately *not* fetched at runtime: a list pulled from the network mid-run is a
list nobody attested, and "which version of the list ran" would be unanswerable at precisely the
moment it mattered.

Adding a project is a PR to that file, which forces a new approved SHA. That speed bump is the
point — the file decides what "well-known" means.

### Pointing at what the list misses

Absence from the notability list is not a judgement about a project; it means Ravn has not
curated it. Two keys in the GitHub collector's `metadata` let a reporter say so:

- `nominate_repos:` — repositories to collect merged-PR counts for. Emitted with
  `notable: false, nominated: true`, and Ravn claims them separately and at lower weight.
- `assertions:` — anything else: another platform's profile, a CVE credit, a package, a talk.

Both ride **inside** the signed digest, which makes them tamper-evident and non-repudiable — and
both are **typed as assertions end to end**, so being inside a signed envelope never makes them
verified. Ravn carries them at the `DISCLOSED` trust class and labels them as the reporter's
words wherever they appear.

They are also how Ravn picks what to build next: what reporters point at most often is the
integration backlog, ranked by real behaviour rather than by guesswork.

## The bundle format (`ravn.profile-bundle/v0`)

```json
{
  "schema": "ravn.profile-bundle/v0",
  "digest": "<the EXACT bytes of profile-digest.json, as a JSON string>",
  "attestation": { "the Sigstore bundle from GitHub's attestations API": "..." }
}
```

`digest` is a STRING, not nested JSON, so a verifier can hash the exact attested bytes before
parsing anything — re-serialized JSON would not hash identically. Inside is a
`ravn.profile-digest/v1` document (`job_id`, `subject.github_login`/`github_id`/`external_id`,
`generated_at`, `collection_config` and the resolved redaction config, the notability set id
and hash, `observations`, `assertions`, and the v0 `signals` object). `attestation` is the
Sigstore bundle object exactly
as `gh attestation download` / `GET /repos/{o}/{r}/attestations/sha256:<digest>` returns it.

The envelope is unchanged at v1 — a verifier hashes bytes and checks a signature, and neither
depends on what the digest says. Bundles produced by a v0 collector still verify and are still
ingested.

## Exporting a program

`.github/workflows/export-program.yml` is a second reusable workflow, for the owner of a
HackerOne program. It runs in their repository, reads who reported and how each report was
decided, and signs one file. It shares the script pin and the config fetch above, and nothing
else. The job says where the file goes, and a run never changes that:

| `job.delivery` | The file | If that fails |
| --- | --- | --- |
| `LOOK_FIRST` | Stays on the run for 30 days, for you to read and then give to Ravn | The run fails |
| `DIRECT` | Is sent to Ravn, where it waits for review. The run keeps no artifact | The run fails, and still keeps no artifact |

| In the file (`ravn.program-export/v1`) | Never in it |
| --- | --- |
| The program's id and handle | Descriptions, comments and attachments |
| Each report's id, and when it was filed | Bounties |
| Its reporter's id and handle | The HackerOne token |
| Its state, in HackerOne's word, and when it was closed | |
| Its title, only if the job asks for titles | |

```yaml
name: Ravn export
run-name: Ravn export ${{ inputs.job-id }}   # how the run is found again
on:
  workflow_dispatch:
    inputs:
      job-id: { required: true, type: string }
jobs:
  export:
    permissions: { contents: read, id-token: write }
    uses: RavnSecurity/ravn-actions/.github/workflows/export-program.yml@<approved sha>
    with:
      job-id: ${{ inputs.job-id }}
    secrets:
      H1_PROGRAM_API_NAME: ${{ secrets.H1_PROGRAM_API_NAME }}
      H1_PROGRAM_API_TOKEN: ${{ secrets.H1_PROGRAM_API_TOKEN }}
```

- **`H1_PROGRAM_API_NAME` is the API token's name**, not a username. That's the opposite of
  `H1_API_IDENTIFIER` above, because this is HackerOne's program API.
- **All or nothing.** If HackerOne stops answering partway, there's no file. A rate limit, a
  server error or a dropped connection is tried four times first. The list is read twice, and the
  run stops if a report filed before it started appeared or went in between.
- **A decision is a report that's closed now.** One that was reopened stays in the file with no
  decision, and the log says how many there were.
- **The log shows counts only**: no handle, report id or title. HackerOne's own error message, and
  the name of a program the token can't read, are printed only in a private repository. A message
  that holds the token is never printed.
- **The signature is public Sigstore's**, made with a pinned `cosign`, so it works in a private
  repository on any plan. The repository's name, the run and the file's hash go in a permanent
  public log. Nothing from inside the file does.
- **With `LOOK_FIRST`, anyone who can read the repository can download the file** for 30 days. In
  a public one, that's anyone signed in to GitHub.
- **A delivery is sent again** on a 429, 500 or 503, or when the connection drops: six tries at
  most, each with a new token, waiting as long as Ravn asks up to five minutes. Any other answer
  is final, and the log shows Ravn's code, message and link.
- **A run that stops tells Ravn why**, whichever the delivery: the step, the status and the reason,
  so the import's page doesn't wait for it. Only the import's owner can read it, so it has
  HackerOne's own words, and Ravn's, from a public repository too. The log then says that the full
  reason is on that page. A token is never sent. If the report can't get through, that's a warning,
  and the run's own error stands.
- The limits are 6 MiB for the file and 8 MiB with its signature.

## Verifying a bundle

```sh
verification/verify.sh ravn-profile-bundle.json
```

Checks, in order: sha256(digest bytes) == the attestation's in-toto subject digest; the
Sigstore signature with `gh attestation verify --signer-workflow
RavnSecurity/ravn-actions/.github/workflows/collect-profile.yml`; and the certificate's Build
Signer Digest against the approved list (fetched from raw `main`, overridable via
`RAVN_PROFILE_APPROVED_SHAS_URL`). Needs `jq`, `sha256sum`/`shasum`, `curl`, and an
authenticated `gh` >= 2.49. Without `gh`, the same bundle verifies with cosign — the exact
commands are in the header of [`verification/verify.sh`](verification/verify.sh).

## ❗Every change to `collect-profile.yml` un-approves the collector

The SHA is the identity. Changing this workflow changes the SHA in the signing certificate, so
until the new one is approved AND the caller is pinned to it, nothing has shipped:

1. Land the collector change on `main`, then append that commit SHA to
   `approved-workflow-shas.txt` (RavnSecurity/ravn-actions#6).
2. Bump the `uses:` pin in the caller — `ravn-attestations`
   (RavnSecurity/ravn-attestations#1), and `ravn-profile-template` while it is still the
   template flow — to the same commit.

Both are required. Approving the SHA without bumping the pin changes nothing; bumping the pin
without approving the SHA makes every submission fail closed as `workflow-not-approved`.

❗The OIDC config change also alters the collector's **inputs**: `config-path` is gone and
`ravn-base-url` is new. A caller that still passes `config-path` fails at dispatch with
"Invalid input", so the pin bump and the `with:` block have to move together.

## The deploy workflow (`deploy.yml`)

The second reusable workflow here is Ravn's own: `.github/workflows/deploy.yml` is the deploy
tail of the six repositories that ship images (ADR ops-007 §1–§2, in ravn-ops). It shares
nothing with the collector but the repository. It lives here because ravn-actions is where
reusable workflows already live, and because the file holds no secret: the AWS account id is an
input, the deploy App's credentials are the callers' org secrets, and the lane list is read at
run time.

**Build once, promote by merge.** A caller runs its own gate, then:

```yaml
deploy:
  needs: check
  uses: RavnSecurity/ravn-actions/.github/workflows/deploy.yml@<tag or sha>
  permissions: { contents: read, id-token: write }
  with:
    images: '[{"name":"svc-greeter"}]'        # monorepo: one entry per product, with dockerfile/target
    aws_account_id: "<account>"
  secrets: inherit                            # RAVN_DEPLOY_APP_ID / RAVN_DEPLOY_APP_PRIVATE_KEY
```

With the lane list from argo-apps `lanes/lanes.yaml` (the copy ravn-ops' `main` apply
publishes; this workflow never reads ravn-ops), a push to lane *k*'s branch is one of three
things:

| | what happens |
| --- | --- |
| **k = 0** | build `sha-<7>` from HEAD, push to ECR `ravn/<name>`, write lane 0's record |
| **k ≥ 1, HEAD is a merge whose second parent is on lane k−1's branch** | **promote**: lane k−1's record must equal `HEAD^2`, then it is copied to lane k. No build |
| **k ≥ 1, anything else** | **hotfix build**, said loudly in the run and the job summary |
| **`rollback_to` set** (a `workflow_dispatch`) | **rollback**: no build; every image must already be in ECR at that tag and the commit on the lane's branch; the record is re-written over whatever it holds. See *Rolling back* |

The record is `lanes/<env>/<name>.yaml` in argo-apps (`image: {tag: sha-<7>}`), written one
commit per image through the Contents API as the `ravn-deploy` App, with the message
`lane <env>: <name> sha-<7> (promoted from <lane> @ <sha>) <run URL>`. Nothing is committed to
the caller's repository, and the workflow holds `contents: read` there. With prod as the only
lane, every push to `main` is a build: today's behaviour minus the commit-back.

❗**The rollback guard.** Before writing, the record's current tag is resolved as a commit in
the caller's repository. If that commit is not an ancestor of the one being deployed, the write
is refused: that is a re-run of an older run after a newer one landed, or a promotion cut before
a hotfix was merged back, and either would roll the lane back with a green build. Rolling back
on purpose is a `rollback_to` run, below: the one mode that skips this guard.

### Rolling back

**A rollback is a deploy** (decided on
[argo-apps#12](https://github.com/RavnSecurity/argo-apps/issues/12)). argo-apps' `validate`
keeps refusing hand-made changes under `lanes/`, so a revert PR is not the way; instead the
same workflow re-records an image an earlier run built, as `ravn-deploy[bot]`, and the run log
plus the record commit are the audit trail. Start one by hand, on the lane's branch:

```sh
gh workflow run deploy.yml --repo RavnSecurity/<caller> --ref <lane branch> -f rollback_to=sha-<7>
```

That is a `workflow_dispatch` of the **caller's** `deploy.yml` with its `rollback_to` input
set — a `sha-<7>` tag, or the full commit SHA — which the caller passes through to this
workflow's `rollback_to`. The run then:

- **Builds nothing.** Every image in `images` must already be in ECR at that tag
  (`aws ecr describe-images`); if any is missing, the run refuses and writes nothing.
- **Checks the target was merged to this lane:** the commit must be an ancestor of the lane's
  branch. A rollback cannot deploy code that was never on the lane.
- **Writes each record over whatever it holds**, skipping the guard above: overwriting a newer
  record is the point. The commit message is
  `lane <env>: <name> sha-<7> (rollback from sha-<old>, by <actor>) <run URL>`, and the job
  summary and a `::warning title=ROLLBACK` annotation per record name the old and new tags and
  who did it.
- **Leaves the next ordinary deploy working.** The record then names an older commit, which is
  an ancestor of the next HEAD, so the guard passes and the next push deploys as usual.

A real rollback refuses to start from any event but `workflow_dispatch`. `dry_run: true` with
`rollback_to` prints the records a rollback would write and writes nothing: with the App
secrets it reads each record to name the tag it would roll back from, and with an
`aws_account_id` it still asks ECR. `deploy-selftest.yml`'s `rollback-dry-run` job is that, for
HEAD, on every push to `main` and on dispatch.

**Dry runs.** `dry_run: true` decides, builds, and prints the record and commit message it would
write; nothing is pushed and nothing is written. A test caller with no App installed passes the
lane list as the `lanes` input (dry runs only; a real run refuses it) and no `aws_account_id`,
and the build runs with no registry at all. `deploy-selftest.yml` is that caller, on every change
to the workflow. The promote, hotfix and rollback branches need two lanes, the previous lane's
record, or an ECR to ask: `test/deploy.test.mjs` drives them by running the three marked bash
blocks out of the workflow file against scratch git repositories, a loopback Contents API and a
stand-in `aws`, so the tested text is the shipped text.

**Pinning.** Callers pin a tag: `deploy-v1` moves with compatible changes, `deploy-v1.<n>.<m>`
does not. The tags are cut on `main` after merge. ❗Not `v1`: a bare major tag on this
repository would read as a collector version, and the collector is pinned by SHA for a reason.

## Running against a local Ravn

Run the scripts directly, outside GitHub Actions, with `RAVN_DEV_BASE_URL` in place of
`RAVN_BASE_URL`:

```sh
RAVN_DEV_BASE_URL=http://localhost:<port> \
ACTIONS_ID_TOKEN_REQUEST_URL=<token endpoint, or a mock of one> \
ACTIONS_ID_TOKEN_REQUEST_TOKEN=<its bearer> \
RAVN_READONLY_TOKEN=<your PAT> \
node scripts/fetch-config.mjs
```

It takes loopback addresses only and is refused when `GITHUB_ACTIONS=true`. The workflow has no
input for it. `test/mocks.mjs` has a mock of both endpoints. To run the whole workflow against
another Ravn, change the list in `scripts/lib/base-url.mjs` on a branch and call that commit.

## Tests

```sh
node --test test/*.test.mjs
```

Node's own test runner against real loopback servers standing in for Ravn and for GitHub — no
dependencies, nothing to install, consistent with the collector itself shipping none. The
collector scripts run as child processes, which is how a runner runs them and the only way to
assert on what they print and write.

`test/collect.test.mjs` carries the proof that matters: it hashes `profile-digest.json` exactly
as the workflow attests it, then shows the hash moves when `job_id` or `collection_config` is
removed. A field whose removal does not change the hash was never covered by it.

## Approving a new collector version (maintainers)

The SHA that matters is the commit reachable from `main` that a caller pins (for squash/merge
PRs: the merge commit on `main`). After a collector change lands:

1. Append the new commit SHA to `approved-workflow-shas.txt` with a
   `# <sha> <date> <why>` comment line. Never rewrite existing entries.
2. Bump the pinned `uses:` SHA in
   `ravn-profile-template/.github/workflows/generate-ravn-profile.yml` to the same commit.

## Repo layout

- `.github/workflows/collect-profile.yml` — the reusable collector workflow (the attested
  identity).
- `.github/workflows/export-program.yml` — the reusable program export. `scripts/export-program.mjs`
  reads and writes the file, `scripts/bundle-program.mjs` puts it with its signature,
  `scripts/lib/h1-program.mjs` is HackerOne's program API and `scripts/lib/program-export.mjs` is
  the file's format.
- `.github/workflows/deploy.yml` — Ravn's reusable deploy workflow: build once, promote by
  merge, write the lane record (ADR ops-007). `deploy-selftest.yml` dry-runs it;
  `test/deploy.test.mjs` runs its decision blocks against scratch repos and a loopback API.
- `scripts/fetch-config.mjs` — preflight: mints the OIDC token, fetches the config, prints it,
  checks required secrets. ❗Lives here, not in the caller's workflow (D13).
- `scripts/collect.mjs` — the collection script; config-driven redaction, aggregates only.
- `scripts/lib/collection.mjs` — the runner's side of `ravn.collection-config/v1`: the provider
  registry, the refusal table, preflight.
- `scripts/lib/api-error.mjs` — a failed API call, and the check its message passes before printing.
- `scripts/lib/ravn-config.mjs` — mints the OIDC token and asks Ravn for the job, for both workflows.
- `scripts/lib/base-url.mjs` — the Ravn API URLs this collector version talks to.
- `scripts/lib/config.mjs` — sharing preferences and their conservative defaults. ❗Deliberately
  dependency-free, like everything else here: this runs in the reporter's environment against a
  token they mint, and they should be able to audit it in two minutes. `npm install` in the
  collector step would also mean the attested SHA no longer pins everything that runs.
- `scripts/lib/notability.mjs` — loads and hashes the notability set from disk.
- `test/` — `node --test`, real loopback mocks, no dependencies. Run it as
  `node --test test/*.test.mjs`; `node --test test/` sweeps the helper modules in and
  fails misleadingly.
- `test/fixtures/refusals-live.json` — refusal bodies **captured verbatim from production**,
  with the exact request and capture time recorded alongside each one. The tests that read it
  take the expected deeplink out of the captured body rather than restating it, so a
  server-side rename fails the build instead of passing unnoticed. Never hand-edit a
  `bodyText`: a fixture we wrote ourselves is what let #11 through.
- `scripts/get-ravn-profile.sh` — ❗RETIRED. A redirect to the portal; it collects nothing.
- `notability/notable-projects.txt` — the published notability set. Governed like the SHA list.
- `verification/verify.sh` — third-party bundle verifier.
- `approved-workflow-shas.txt` — the published trust list.

## Where the trust list is read from

Ravn fetches `approved-workflow-shas.txt` from raw `main`. ❗The filename matters: the platform
fails **closed**, so a wrong URL and an empty list are the same value, and every submission is
rejected as `workflow-not-approved` with nothing saying why. If submissions start failing that
way, check `RAVN_APPROVED_SHAS_URL` first.
