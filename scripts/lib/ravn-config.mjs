/**
 * The run's conversation with Ravn: mint GitHub's OIDC token, ask for the job.
 *
 * Shared by every recipe in this repository. What each one does with the answer is
 * its own: `scripts/fetch-config.mjs`, `scripts/export-program.mjs`.
 */

import { describeRefusal } from "./collection.mjs";

const AUDIENCE = process.env.RAVN_OIDC_AUDIENCE || "https://ravnsecurity.io";

export const die = (msg) => {
  console.error(`::error::${String(msg).split("\n")[0]}`);
  console.error(msg);
  process.exit(1);
};

/**
 * Mint an OIDC token for Ravn's audience.
 *
 * ❗The empty-URL case is called out on its own because every downstream error
 * it causes is misleading. When `id-token: write` is missing from the job — or
 * an org policy blocks OIDC — Actions simply does not inject
 * ACTIONS_ID_TOKEN_REQUEST_URL, and the run then fails with an unauthenticated
 * request against Ravn, which reads as "Ravn is broken" or "my job is not
 * registered". Naming the real cause here saves the reporter that hunt.
 *
 * ❗The default audience is NOT usable. GitHub's default is the repository
 * owner's URL, and every repo in every org already holds such a token — so it
 * is not a credential, and Ravn refuses it. The audience is always explicit.
 *
 * `fail` is told why there's no token, and must not return. It ends the run by default.
 */
export async function mintOidcToken({ fail = die } = {}) {
  const url = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;

  if (!url || !requestToken) {
    fail(
      [
        "No OIDC token endpoint available to this job.",
        "",
        "ACTIONS_ID_TOKEN_REQUEST_URL is empty, which means one of:",
        "  - the job is missing `permissions: id-token: write`;",
        "  - an organisation or enterprise policy disables OIDC for this repository;",
        "  - this is not a GitHub-hosted Actions run at all.",
        "",
        "Ravn's config endpoint authenticates with that token and nothing else, so",
        "the run stops here. Every later error would be a misleading symptom of this one.",
      ].join("\n"),
    );
  }

  const res = await fetch(`${url}&audience=${encodeURIComponent(AUDIENCE)}`, {
    headers: { Authorization: `Bearer ${requestToken}`, Accept: "application/json" },
  }).catch((e) => fail(`Could not reach the Actions OIDC token endpoint: ${e.message}`));

  if (!res.ok) fail(`Actions refused to mint an OIDC token: HTTP ${res.status} ${res.statusText}`);
  const body = await res.json().catch(() => null);
  const token = body?.value;
  if (!token) fail("The Actions OIDC endpoint returned no token value.");

  // Belt and braces: never printed by this script, but a mask means an
  // accidental echo anywhere later in the job is redacted rather than logged.
  console.log(`::add-mask::${token}`);
  return token;
}

/**
 * POST /attestations/config, and Ravn's answer: `{ status, body, text }`, where `body` is
 * null if it wasn't JSON. A refusal, a redirect or no answer ends the run here.
 *
 * `headers` are extra request headers. `guidance` and `portal` are the words and the
 * fallback link for a refusal, for a caller whose reader isn't a reporter.
 */
export async function postConfig(baseUrl, token, { headers = {}, guidance, portal } = {}) {
  const endpoint = `${baseUrl}/attestations/config`;

  // ❗No request body, by design (ADR §4). Owner, repo, actor, event and runner
  // all arrive in the verified claims; a body would be unauthenticated input
  // duplicating what the token already proves.
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json", ...headers },
    // The config comes from the listed URL itself, so a redirect is not followed.
    redirect: "manual",
  }).catch((e) => die(`Could not reach ${endpoint}: ${e.message}\n  Nothing has been collected.`));

  if (res.status >= 300 && res.status < 400) {
    die(`${endpoint} answered with a redirect (HTTP ${res.status}), which the collector does not follow.\n  Nothing has been collected.`);
  }

  const text = await res.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch {
    /* handled below — a non-JSON body is only ever an error path */
  }

  if (!res.ok) {
    // Ravn's refusals carry a code and a deeplink; tolerate both a flat body and
    // one nested under `error`, so a shape change downgrades the message rather
    // than swallowing the reason.
    const err = body?.error && typeof body.error === "object" ? body.error : body;
    die(
      `${describeRefusal({
        status: res.status,
        code: err?.code,
        message: err?.message,
        // ❗`help` FIRST, and it is the one prod actually sends (#11). ADR
        // security-005 §4 requires the deeplink but never names the field, so
        // svc-reputation's `refuse()` chose `help` and this side chose `link`
        // — and every refusal in prod silently fell back to the portal root
        // while both test suites stayed green. Widened here rather than renamed
        // server-side: the endpoint's shape is already live, and the collector
        // is the half that can absorb a change without a re-approval. Tolerate
        // all three; `test/fetch-config.test.mjs` gates this against captured
        // production bodies, not against a fixture we wrote to match ourselves.
        link: err?.help ?? err?.link ?? err?.url,
        // The support address for `attestation_paused` / `_blocked` (open-reporters Step 2).
        // Ravn's setting, carried in the response; never written in here.
        support: err?.support,
        guidance,
        portal,
      })}\n\nNothing was collected.`,
    );
  }

  return { status: res.status, body, text };
}
