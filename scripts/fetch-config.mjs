#!/usr/bin/env node
/**
 * Preflight: authenticate to Ravn with GitHub's OIDC token, fetch this run's
 * collection config, print it, and stop the run if anything is wrong — before a
 * single API call is made against the reporter's account.
 *
 * ── ❗Why this step lives HERE, in the collector ────────────────────────────
 *
 * It must not be a step in the caller's workflow. The claim Ravn authenticates
 * is `job_workflow_ref`, and that claim only anchors when the executing
 * workflow lives in ANOTHER repository:
 *
 *   plain job in the caller     -> caller's own workflow @refs/heads/main
 *   local reusable (`./…`)      -> caller's other workflow @refs/heads/main
 *   cross-repo reusable         -> THIS repo @<sha>          <- the only useful one
 *
 * A fetch in the caller's workflow yields a token naming a file the caller
 * fully controls: self-referential, and it proves nothing. Ravn would be
 * authenticating the caller's assertion about itself. ADR security-005 D13 —
 * do not move this step.
 *
 * ── What the token is, and is not ──────────────────────────────────────────
 *
 * It is a CHANNEL credential (D1). It proves which repository this run is in,
 * which workflow file at which commit is executing, who dispatched it, and what
 * triggered it. It says nothing about who the reporter is — that comes from
 * whoever minted the PAT the collector then reads the account with (D2).
 *
 * Usage: node scripts/fetch-config.mjs
 *   RAVN_BASE_URL                  Ravn API base; must be listed in lib/base-url.mjs
 *   RAVN_DEV_BASE_URL              local development only: a loopback base, refused in Actions
 *   RAVN_OIDC_AUDIENCE             defaults to https://ravnsecurity.io
 *   RAVN_COLLECTION_CONFIG                where to write the response (default ravn-collection-config.json)
 *   ACTIONS_ID_TOKEN_REQUEST_URL   set by Actions when the job has `id-token: write`
 *   ACTIONS_ID_TOKEN_REQUEST_TOKEN ditto
 */

import { writeFileSync } from "node:fs";
import { resolveBaseUrl } from "./lib/base-url.mjs";
import { collectorFor, preflight, validateResponse } from "./lib/collection.mjs";
import { resolveConfig } from "./lib/config.mjs";
import { die, mintOidcToken, postConfig } from "./lib/ravn-config.mjs";

const OUT = process.env.RAVN_COLLECTION_CONFIG || "ravn-collection-config.json";

async function fetchConfig(baseUrl, token) {
  const { status, body, text } = await postConfig(baseUrl, token);
  if (!body) die(`Ravn returned HTTP ${status} with a body that is not JSON:\n${text.slice(0, 500)}`);

  const errs = validateResponse(body);
  if (errs.length) {
    die(`Ravn's config response is not one this collector version can execute:\n  - ${errs.join("\n  - ")}`);
  }
  return { body, text };
}

async function main() {
  // First, before a token exists to send anywhere.
  let baseUrl;
  try {
    baseUrl = resolveBaseUrl();
  } catch (e) {
    die(`${e.message}\n\nNothing has been collected.`);
  }

  const token = await mintOidcToken();
  const { body, text } = await fetchConfig(baseUrl, token);

  console.log(`Collection job ${body.job.id} (expires ${body.job.expiresAt})`);
  console.log("");

  // ── ❗D12, half one: the reporter sees what is about to happen while they can
  //    still cancel. Printed BEFORE preflight and long before collection, so
  //    even a run that fails preflight shows the config it was handed.
  console.log("::group::Resolved collection config (as delivered by Ravn, verbatim)");
  console.log(text);
  console.log("::endgroup::");
  console.log("Collection config:");
  console.log(JSON.stringify(body.config, null, 2));

  const github = collectorFor(body.config, "github");
  if (github) {
    const { cfg, unknown } = resolveConfig(github.metadata);
    console.log("");
    console.log("GitHub sharing preferences, resolved over this collector's defaults:");
    for (const [k, v] of Object.entries(cfg)) {
      console.log(`  ${k}: ${JSON.stringify(v)}`);
    }
    if (unknown.length) {
      console.log(`  note: keys this collector version does not know, ignored: ${unknown.join(", ")}`);
    }
  }
  console.log("");

  // ── preflight (ADR §4): a missing secret fails HERE, naming itself.
  const { missing, unsupported, runnable } = preflight(body.config);
  for (const p of unsupported) {
    console.log(
      `::warning::Config asks for provider '${p}', which this collector version cannot run. Skipping it.`,
    );
  }
  if (missing.length) {
    die(
      [
        "Preflight failed: a secret this config requires is not set on the runner.",
        "",
        ...missing.map((m) => `  - ${m.secret}  (required by the '${m.provider}' collector)`),
        "",
        ...(missing.some((m) => m.secret === "RAVN_READONLY_TOKEN")
          ? [
              "RAVN_READONLY_TOKEN is a read-only personal access token for your own GitHub",
              "account. Create one at https://github.com/settings/personal-access-tokens/new",
              "",
            ]
          : []),
        "Set it as a repository secret and re-run. Nothing has been collected.",
      ].join("\n"),
    );
  }
  if (!runnable.length) {
    die("Preflight failed: this config names no provider that this collector version can run.");
  }

  // The exact bytes Ravn sent, on disk for the collector to embed in the digest.
  writeFileSync(OUT, text);
  console.log(`Preflight OK — providers to run: ${runnable.join(", ")}. Config written to ${OUT}.`);
}

main().catch((e) => die(e?.stack || String(e)));
