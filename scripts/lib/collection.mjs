/**
 * The runner's side of `ravn.collection-config/v1` — ADR security-005 §4.
 *
 * Ravn validates a config on WRITE, at job creation, where a human is present to
 * fix what is refused (`ravn-platform` services/reputation/src/collection/config.ts).
 * This module is the READ side: it does the small number of checks a runner has
 * to do anyway to execute the document, and nothing more.
 *
 * ❗The document is executed, never interpreted. `provider` selects a collector
 * the runner already knows how to run; `required.secrets` is a preflight
 * contract; `metadata` is the provider's own. Nothing here reasons about what
 * Ravn "meant" — a config the runner cannot execute is a refusal the reporter
 * reads, not a guess the runner makes on their behalf.
 */

import { existsSync, readFileSync } from "node:fs";

/** The schema this runner speaks. Carried alongside the document, never inside. */
export const COLLECTION_CONFIG_SCHEMA = "ravn.collection-config/v1";
export const COLLECTION_CONFIG_VERSION = 1;

/**
 * Providers this collector version can actually execute, and the secrets each
 * one reads.
 *
 * ❗Mirrors `PROVIDER_SECRETS` on Ravn's write side, and the mirror is the point:
 * the bug the registry exists to catch is a config naming a secret no collector
 * reads, which sends the reporter to set something that changes nothing.
 *
 * ❗`RAVN_READONLY_TOKEN`, not `GH_TOKEN`. `GH_TOKEN` is the GitHub CLI's own
 * credential variable, so that name would quietly promote a narrow, read-only
 * PAT into the ambient credential for every tool in the job.
 */
export const IMPLEMENTED_PROVIDERS = {
  github: { secrets: ["RAVN_READONLY_TOKEN"] },
  /**
   * ❗TWO secrets, not one. HackerOne's hacker API is HTTP Basic over
   * `username:token`, so a token on its own cannot authenticate — and
   * `H1_API_IDENTIFIER` is the reporter's HackerOne username — the handle they
   * log in with — not the name they gave the token.
   * Naming only the token here would pass preflight and then 401 in the middle
   * of the run, which is the precise failure this registry exists to prevent.
   */
  hackerone: { secrets: ["H1_API_IDENTIFIER", "H1_API_TOKEN"] },
};

/**
 * Where a reporter goes when Ravn refuses.
 *
 * ❗The link Ravn sends WITH the refusal wins; this table is the fallback for a
 * response that carries a code and no link, and for a transport failure where
 * there is no response at all. A refusal that sends someone to a search engine
 * is a refusal that costs them an afternoon.
 */
export const PORTAL_URL = process.env.RAVN_PORTAL_URL || "https://apps.ravnsecurity.io/app/profile";

/** Per-code guidance. Keys are the codes in ADR security-005 §4's refusal table. */
export const REFUSALS = {
  "missing-token": "The collector presented no bearer token. This is a collector bug — please report it.",
  "invalid-token":
    "Ravn could not verify the OIDC token (signature, issuer, audience or expiry). If this run is not on a GitHub-hosted runner, or the workflow was copied rather than called as a reusable workflow, that is the usual cause.",
  "event-not-dispatch":
    "Collection runs only on `workflow_dispatch`. Start it from the Actions tab; a push, schedule or pull_request trigger is refused server-side.",
  "no-binding":
    "No active collection job for this owner/repo. Create one in the Ravn portal, naming THIS repository, then re-run.",
  "repo-mismatch":
    "This job is bound to a different repository than the one this run is in. A job binds to the first repository that fetches it.",
  "job-locked":
    "You accepted the result of this job, so it is frozen. Draft a new config from it in the portal and re-run.",
  "job-expired": "This job is past its expiry. Create a new one in the portal and re-run.",
  /**
   * ❗The attestation gate (open-reporters spec, Step 2). None of these may read
   * like `collector-not-approved`: that tells a reporter their workflow is
   * wrong, and they will go and "fix" a repo that is fine. These are the spec's
   * words, not a paraphrase — the portal shows the same ones. (The portal's
   * *We'll say here when it's back* is left off: "here" is a run log that ends.)
   */
  attestation_paused:
    "Attestation is paused for everyone right now. Nothing you've already attested is affected. Try again later.",
  attestation_blocked:
    "Attestation is turned off for your account. Your profile and everything you've attested are kept.",
  /** Ravn could not tell whether attestation is on for this person, so it refused: nothing is inferred. */
  attestation_unavailable:
    "Attestation is temporarily unavailable: Ravn couldn't check right now. Try again in a minute.",
};

/**
 * Codes a reporter can't fix themselves, so the way forward is a person at
 * Ravn, not a page. The run log cannot open mail, so it prints the support
 * address, the code to quote, and the subject the portal's Contact support
 * template would use. Value: the product's display name, for that subject.
 */
const SUPPORT_CODES = {
  attestation_paused: "Attestation",
  attestation_blocked: "Attestation",
};

/**
 * Codes whose `message` is never printed. ❗A gate refusal may carry staff's
 * reason for the switch; reasons stay internal (integrations rule 8a), and the
 * reporter sees only the code and its copy.
 */
const REASONLESS_CODES = new Set(["attestation_paused", "attestation_blocked", "attestation_unavailable"]);

/**
 * The support address Ravn sent with a refusal, or null.
 *
 * ❗Never hard-coded. The address is system config on Ravn's side
 * (`support.contact`), so changing it is a setting, not a collector release —
 * and a collector release is a re-approval plus a pin bump in every caller.
 * `support` wins; a `mailto:` deeplink is read as the address it opens.
 */
export function supportAddress({ support, link }) {
  if (typeof support === "string" && support.trim()) return support.trim();
  if (typeof link === "string" && /^mailto:/i.test(link)) {
    const addr = decodeURIComponent(link.slice("mailto:".length).split("?")[0]).trim();
    if (addr) return addr;
  }
  return null;
}

/**
 * Format a refusal for the run log: what happened, and where to go about it.
 * `guidance` and `portal` default to a reporter's. `what` is what was refused.
 */
export function describeRefusal({
  status,
  code,
  message,
  link,
  support,
  guidance = REFUSALS,
  portal = PORTAL_URL,
  what = "the config request",
}) {
  const known = code && Object.hasOwn(guidance, code);
  const lines = [
    `Ravn refused ${what}: ${code ?? "unknown"}${status ? ` (HTTP ${status})` : ""}`,
  ];
  if (message && !(known && REASONLESS_CODES.has(code))) lines.push(`  ${message}`);
  if (known) lines.push(`  ${guidance[code]}`);
  else if (!message) lines.push("  Ravn returned no code this collector version recognises.");
  const isMailto = typeof link === "string" && /^mailto:/i.test(link);
  if (known && Object.hasOwn(SUPPORT_CODES, code)) {
    // ❗Address, code and subject, nothing else: support finds the event by the
    // code, and the reason stays on Ravn's side (integrations rule 8a).
    const addr = supportAddress({ support, link });
    lines.push(`  Contact support: ${addr ?? "(Ravn sent no support address with this refusal)"}  — quote the code ${code}`);
    lines.push(`  Subject: [Ravn] ${SUPPORT_CODES[code]} — ${code}`);
    if (link && !isMailto) lines.push(`  ${link}`);
    return lines.join("\n");
  }
  lines.push(`  ${link ? link : `${portal}  (Ravn sent no deeplink with this refusal)`}`);
  return lines.join("\n");
}

/**
 * Shape checks on a 200 body. Deliberately shallow.
 *
 * ❗Structural only — enough to know the runner can execute the document, not a
 * re-implementation of Ravn's validator. Duplicating that here would put two
 * definitions of "valid" in two repos on two release cadences, and the one that
 * runs in the reporter's environment would be the stale one.
 */
export function validateResponse(body) {
  const errs = [];
  const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
  if (!isObj(body)) return ["response body is not an object"];

  if (!isObj(body.job)) errs.push("job is missing");
  else {
    if (typeof body.job.id !== "string" || body.job.id === "") errs.push("job.id is missing");
    // ISO 8601 at UTC on a type-lossy boundary; carried, not parsed into a Date.
    if (typeof body.job.expiresAt !== "string" || body.job.expiresAt === "") {
      errs.push("job.expiresAt is missing");
    }
  }

  if (!isObj(body.config)) {
    errs.push("config is missing");
    return errs;
  }
  if (body.config.version !== COLLECTION_CONFIG_VERSION) {
    errs.push(`config.version must be ${COLLECTION_CONFIG_VERSION}, got ${JSON.stringify(body.config.version)}`);
  }
  if (!Array.isArray(body.config.collectors) || body.config.collectors.length === 0) {
    errs.push("config.collectors must be a non-empty array");
  }
  return errs;
}

/** The collector entry for a provider, or null. */
export function collectorFor(config, provider) {
  return (config?.collectors ?? []).find((c) => c?.provider === provider) ?? null;
}

/**
 * Preflight: which required secrets are absent from the environment.
 *
 * ❗Checked BEFORE collecting, so a missing secret fails naming something the
 * reporter can act on — rather than as a thin or empty digest they discover an
 * hour later and cannot explain.
 *
 * ❗Only providers this collector version implements are checked. A config
 * naming a provider we cannot run yet (`hackerone` is specified but not built)
 * is reported as a skip, not as a missing secret: failing there would tell the
 * reporter to set a secret that nothing on this runner would read.
 */
export function preflight(config, env = process.env) {
  const missing = [];
  const unsupported = [];
  const runnable = [];

  for (const c of config?.collectors ?? []) {
    const provider = c?.provider;
    const impl = provider && Object.hasOwn(IMPLEMENTED_PROVIDERS, provider) ? IMPLEMENTED_PROVIDERS[provider] : null;
    if (!impl) {
      unsupported.push(String(provider ?? "(unnamed)"));
      continue;
    }
    runnable.push(provider);
    // What this collector reads, whether or not the config lists it, plus
    // whatever else the config asks for.
    for (const name of new Set([...impl.secrets, ...(c?.required?.secrets ?? [])])) {
      if (typeof name !== "string" || name === "") continue;
      if (!env[name]) missing.push({ provider, secret: name });
    }
  }
  return { missing, unsupported, runnable };
}

/**
 * The config `fetch-config.mjs` wrote, as the collectors read it.
 *
 * ❗One reader, because there are now two collectors. This was inline in
 * `collect.mjs`; a second copy in the HackerOne collector would be a second
 * place for the env-var name and the "run fetch-config first" message to drift,
 * and the drift would only show up as a confusing failure inside someone else's
 * Actions run.
 */
export function readDeliveredConfig() {
  const path = process.env.RAVN_COLLECTION_CONFIG || "ravn-collection-config.json";
  if (!existsSync(path)) {
    console.error(
      `::error::No collection config at ${path}. This script runs after ` +
        "scripts/fetch-config.mjs, which fetches the config over OIDC and writes it there.",
    );
    process.exit(1);
  }
  const response = JSON.parse(readFileSync(path, "utf8"));
  return { response, config: response.config, jobId: response.job?.id ?? null };
}
