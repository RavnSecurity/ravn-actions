/** Which Ravn the collector talks to, and that anything else stops the run first. */

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import test from "node:test";
import { RAVN_BASE_URLS, resolveBaseUrl } from "../scripts/lib/base-url.mjs";
import { REPO, run, scratch } from "./helpers.mjs";
import { startRavn } from "./mocks.mjs";

const LIVE = "https://apps.ravnsecurity.io/api/reputation";
const WORKFLOW = readFileSync(join(REPO, ".github/workflows/collect-profile.yml"), "utf8");

test("the workflow's default is a listed base URL", () => {
  const [, dflt] = WORKFLOW.match(/ravn-base-url:[\s\S]*?default: (\S+)/);
  assert.equal(dflt, LIVE);
  assert.ok(RAVN_BASE_URLS.includes(dflt));
  assert.equal(resolveBaseUrl({ RAVN_BASE_URL: dflt }), LIVE);
  assert.equal(resolveBaseUrl({ RAVN_BASE_URL: `${LIVE}/` }), LIVE);
});

for (const base of [
  "https://example.com/api/reputation",
  "https://apps.ravnsecurity.io.example.com/api/reputation",
  "https://apps.ravnsecurity.io@example.com/api/reputation",
  "https://other.ravnsecurity.io/api/reputation",
  "https://apps.ravnsecurity.io:8443/api/reputation",
  "http://apps.ravnsecurity.io/api/reputation",
  "https://apps.ravnsecurity.io/elsewhere",
  `${LIVE}/../elsewhere`,
  `${LIVE}?x=`,
  "http://127.0.0.1:4000",
  "",
]) {
  test(`RAVN_BASE_URL ${JSON.stringify(base)} is refused`, () => {
    assert.throws(() => resolveBaseUrl({ RAVN_BASE_URL: base }), /ravn-base-url/);
  });
}

test("an unlisted base stops the run before a token is minted or anything is fetched", async () => {
  const ravn = await startRavn({ respond: () => ({ status: 200, body: {} }) });
  const cwd = scratch();
  const r = await run("fetch-config.mjs", {
    cwd,
    env: {
      GITHUB_ACTIONS: "true",
      ACTIONS_ID_TOKEN_REQUEST_URL: ravn.oidcRequestUrl,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: "runtime-request-token",
      RAVN_BASE_URL: ravn.origin,
      RAVN_READONLY_TOKEN: "ghp_fake_readonly",
    },
  });
  await ravn.close();

  assert.equal(r.code, 1);
  assert.match(r.stderr, /::error::`ravn-base-url` is not a Ravn API/);
  assert.match(r.stderr, /Nothing has been collected/);
  assert.equal(ravn.seen.requestToken, null, "an OIDC token was requested");
  assert.equal(ravn.seen.bearer, null, "the config endpoint was called");
  assert.ok(!existsSync(join(cwd, "ravn-collection-config.json")));
});

test("the development base is loopback only", () => {
  for (const ok of ["http://127.0.0.1:4000", "http://localhost:4000/api/reputation/", "http://[::1]:4000"]) {
    assert.equal(resolveBaseUrl({ RAVN_DEV_BASE_URL: ok }), ok.replace(/\/$/, ""));
  }
  for (const no of ["https://example.com", "http://localhost.example.com", "http://localhost@example.com", LIVE]) {
    assert.throws(() => resolveBaseUrl({ RAVN_DEV_BASE_URL: no }), /must be a loopback address/);
  }
  assert.throws(() => resolveBaseUrl({ RAVN_DEV_BASE_URL: "nonsense" }), /is not a URL/);
});

test("the development base is refused inside Actions, and the workflow never sets it", () => {
  assert.throws(
    () => resolveBaseUrl({ GITHUB_ACTIONS: "true", RAVN_BASE_URL: LIVE, RAVN_DEV_BASE_URL: "http://127.0.0.1:4000" }),
    /refused inside GitHub Actions/,
  );
  assert.ok(!WORKFLOW.includes("RAVN_DEV_BASE_URL"));
});

test("a redirect from the config endpoint is not followed", async () => {
  let followed = false;
  const server = createServer((req, res) => {
    if (req.url.startsWith("/oidc")) return res.end(JSON.stringify({ value: "a.b.c" }));
    if (req.url === "/attestations/config") return res.writeHead(307, { location: "/moved" }).end();
    followed = true;
    res.end("{}");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const r = await run("fetch-config.mjs", {
    cwd: scratch(),
    env: {
      ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/oidc?v=1`,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: "t",
      RAVN_DEV_BASE_URL: origin,
    },
  });
  await new Promise((done) => server.close(done));

  assert.equal(r.code, 1);
  assert.match(r.stderr, /answered with a redirect \(HTTP 307\)/);
  assert.equal(followed, false);
});
