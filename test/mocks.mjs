/**
 * Mock Ravn and mock GitHub, on loopback.
 *
 * ❗Node's own `node:http` and `node:test`, and nothing else. This repo has no
 * dependencies on purpose: `npm install` in the collector step would mean the
 * attested SHA no longer pins everything that runs, and a test tree that needs
 * a package manager is a test tree that rots the moment the collector is the
 * only thing anyone touches.
 *
 * Real servers rather than a monkey-patched `fetch`, because the collector runs
 * as a child process here — which is how a runner runs it, and the only way to
 * observe what it actually writes to the log and to disk.
 */

import { createHash } from "node:crypto";
import { createServer } from "node:http";

const listen = (handler) =>
  new Promise((resolve) => {
    const server = createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        server,
        origin: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });

const readBody = (req) =>
  new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => {
      data += c;
    });
    req.on("end", () => resolve(data));
  });

/** Send a test's own answer, if it gave one. */
const answered = (res, answer) => {
  if (!answer) return false;
  const { status = 200, body, headers = {} } = answer;
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
  return true;
};

/**
 * Ravn's side: the Actions OIDC token endpoint (which is GitHub's, but lives
 * here so one server covers the whole exchange) and POST /attestations/config.
 *
 * `respond` receives the presented bearer token and returns `{status, body}`,
 * so a test drives a refusal without any special-casing in the collector.
 */
export async function startRavn({
  respond,
  oidcToken = "header.payload.signature",
  // Answers first, one per call and then none, for the two endpoints of D17. "drop" cuts the
  // connection before the body is kept, and "drop-after" once it has been.
  deliver = [],
  failure = [],
} = {}) {
  const held = new Map();
  const deliveries = [];
  const reports = [];
  const used = new Set();
  let minted = 0;
  let newest = null;
  const seen = { audience: null, bearer: null, requestToken: null, method: null, bodyBytes: null, job: null };

  const mock = await listen(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");

    if (url.pathname === "/oidc") {
      seen.audience = url.searchParams.get("audience");
      seen.requestToken = req.headers.authorization;
      res.writeHead(200, { "content-type": "application/json" });
      newest = minted++ ? `${oidcToken}-${minted}` : oidcToken;
      res.end(JSON.stringify({ value: newest, count: 1 }));
      return;
    }

    if (url.pathname === "/attestations/config") {
      seen.bearer = req.headers.authorization;
      used.add(seen.bearer);
      seen.method = req.method;
      seen.job = req.headers["ravn-job"] ?? null;
      seen.bodyBytes = (await readBody(req)).length;
      const { status, body } = respond ? respond(seen) : { status: 500, body: { code: "no-responder" } };
      res.writeHead(status, { "content-type": "application/json" });
      res.end(typeof body === "string" ? body : JSON.stringify(body));
      return;
    }

    // ADR security-005 D17, as it's written there.
    const sending = { "/attestations/deliver": [deliver, deliveries], "/attestations/failure": [failure, reports] }[url.pathname];
    if (sending) {
      const [answers, calls] = sending;
      const text = await readBody(req);
      const bearer = req.headers.authorization;
      const fresh = bearer === `Bearer ${newest}` && !used.has(bearer);
      used.add(bearer);
      calls.push({ method: req.method, job: req.headers["ravn-job"] ?? null, bearer, fresh, text });
      const next = answers.shift();
      if (next === "drop") return req.socket.destroy();
      if (next && next !== "drop-after") return answered(res, next);
      const refuse = (status, code) => answered(res, { status, body: { ok: false, code, message: `Refused: ${code}`, help: `https://docs.example/${code}` } });
      if (!fresh) return refuse(401, "invalid-token");
      if (!req.headers["ravn-job"]) return refuse(404, "no-binding");
      const body = JSON.parse(text);
      if (calls === reports) {
        if (typeof body.message !== "string" || !body.message || text.length > 16 * 1024) return refuse(400, "bad-report");
        return answered(res, { body: { ok: true } });
      }
      if (body.schema !== "ravn.profile-bundle/v0" || typeof body.digest !== "string" || !body.attestation) return refuse(422, "not-a-bundle");
      const sha256 = createHash("sha256").update(body.digest).digest("hex");
      const receipt = held.get(sha256) ?? {
        id: `receipt-${held.size + 1}`,
        status: "HELD",
        sha256,
        receivedAt: "2026-12-29T10:00:00.000Z",
        expiresAt: "2027-01-28T10:00:00.000Z",
      };
      held.set(sha256, receipt);
      if (next === "drop-after") return req.socket.destroy();
      return answered(res, { body: { ok: true, receipt } });
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ code: "not-found" }));
  });

  return { ...mock, seen, held, deliveries, reports, oidcRequestUrl: `${mock.origin}/oidc?api-version=2.0` };
}

/**
 * Enough of GitHub's REST and GraphQL surface for the collector to complete a
 * run: an account, a repo list, contribution totals, per-repository
 * contributions, and the merged-PR search.
 */
export async function startGitHub({
  login = "reporter",
  id = 4242,
  // Status codes to answer the two repo listings with instead of a list, so a
  // test can prove a failed listing is never recorded as an empty one (#32).
  // `GET /user`, the token's own account.
  userStatus = 200,
  userReposStatus = 200,
  publicReposStatus = 200,
  publicRepoCount = null,
  // Answers first: `(call) => ({status, body, headers}) | null`, where `call` is
  // `{path, query, variables}`. A string body is sent as it is.
  respond = () => null,
} = {}) {
  const calls = [];

  const user = {
    login,
    id,
    created_at: "2015-03-04T10:00:00Z",
    followers: 128,
    public_repos: 31,
  };

  const repos = [
    { full_name: `${login}/sbom-differ`, name: "sbom-differ", private: false, fork: false, language: "Go", stargazers_count: 91, pushed_at: "2026-08-01T00:00:00Z", topics: ["sbom", "supply-chain"] },
    { full_name: `${login}/dotfiles`, name: "dotfiles", private: false, fork: false, language: "Shell", stargazers_count: 3, pushed_at: "2026-02-01T00:00:00Z", topics: [] },
    { full_name: `${login}/private-notes`, name: "private-notes", private: true, fork: false, language: "TypeScript", stargazers_count: 0, pushed_at: "2026-07-01T00:00:00Z", topics: [] },
  ];

  // Many public repos when asked for, so paging past the first 100 is exercised.
  const publicRepos =
    publicRepoCount == null
      ? repos.filter((r) => !r.private)
      : Array.from({ length: publicRepoCount }, (_, i) => ({
          full_name: `${login}/repo-${i}`,
          name: `repo-${i}`,
          private: false,
          fork: i % 5 === 0,
          language: ["Go", "TypeScript", "Python"][i % 3],
          stargazers_count: i,
          pushed_at: "2026-01-01T00:00:00Z",
          topics: [],
        }));

  const mock = await listen(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    calls.push(`${req.method} ${url.pathname}`);
    const json = (status, body) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    const gql = req.method === "POST" ? JSON.parse(await readBody(req)) : {};
    if (answered(res, respond({ path: url.pathname, ...gql }))) return;

    if (req.method === "GET" && url.pathname === "/user") {
      return userStatus === 200 ? json(200, user) : json(userStatus, { message: "Bad credentials" });
    }
    // Any public profile resolves by name, as it does on GitHub.
    const named = req.method === "GET" && url.pathname.match(/^\/users\/([^/]+)$/);
    if (named) return json(200, { ...user, login: named[1] });
    const page = Number(url.searchParams.get("page") ?? 1);
    const perPage = Number(url.searchParams.get("per_page") ?? 30);
    const paged = (list) => list.slice((page - 1) * perPage, page * perPage);

    // The authenticated listing: what the token can see. Used only for the
    // private count now, and the endpoint a scope-less token 403s on.
    if (req.method === "GET" && url.pathname === "/user/repos") {
      if (userReposStatus !== 200) return json(userReposStatus, { message: "Resource not accessible by personal access token" });
      const vis = url.searchParams.get("visibility");
      return json(200, paged(repos.filter((r) => !vis || vis === "all" || (vis === "private") === r.private)));
    }
    // The public listing: needs no scope, owned repos only.
    if (req.method === "GET" && url.pathname === `/users/${login}/repos`) {
      if (publicReposStatus !== 200) return json(publicReposStatus, { message: "API rate limit exceeded" });
      return json(200, paged(publicRepos));
    }
    if (req.method === "GET" && url.pathname === `/users/${login}/orgs`) {
      return json(200, [{ login: "openssf" }]);
    }

    if (req.method === "POST" && url.pathname === "/graphql") {
      const { query, variables } = gql;
      const year = Number(String(variables?.from ?? "").slice(0, 4));

      if (query.includes("search(")) {
        // Merged PRs by this account into a given repo.
        return json(200, { data: { search: { issueCount: variables.q.includes("golang/go") ? 7 : 2 } } });
      }
      if (query.includes("pullRequestContributionsByRepository")) {
        return json(200, {
          data: {
            user: {
              contributionsCollection: {
                pullRequestContributionsByRepository: [
                  { repository: { nameWithOwner: "golang/go", isPrivate: false, stargazerCount: 123000 }, contributions: { totalCount: 3 } },
                  { repository: { nameWithOwner: "someone/not-on-the-list", isPrivate: false, stargazerCount: 40 }, contributions: { totalCount: 2 } },
                  { repository: { nameWithOwner: "acme/internal-thing", isPrivate: true, stargazerCount: 0 }, contributions: { totalCount: 9 } },
                ],
                commitContributionsByRepository: [
                  { repository: { nameWithOwner: "golang/go", isPrivate: false, stargazerCount: 123000 }, contributions: { totalCount: 11 } },
                ],
              },
            },
          },
        });
      }
      return json(200, {
        data: {
          user: {
            contributionsCollection: {
              totalCommitContributions: 100 + year,
              totalPullRequestContributions: 20,
              totalPullRequestReviewContributions: 5,
              totalIssueContributions: 3,
              restrictedContributionsCount: 40,
            },
          },
        },
      });
    }

    return json(404, { message: "not found" });
  });

  return { ...mock, calls, user };
}

/**
 * HackerOne's hacker API, enough of it for a collection to complete.
 *
 * ❗The credential is CHECKED, not ignored. The one failure a reporter will
 * really hit is a Basic pair HackerOne refuses — most often the token's name
 * where their username goes — and a mock that accepts anything cannot prove the
 * collector says something useful when that happens. So: this mock 401s unless the Basic pair matches,
 * exactly as HackerOne does.
 */
export async function startHackerOne({
  identifier = "ravn-collector-token",
  token = "h1_fake_token",
  username = "ave.rez",
  userId = 88213,
  reports = null,
  earnings = null,
  // Who the reports name. The caller, unless a test says otherwise.
  reportedBy = null,
  // As in `startGitHub`, for calls whose credential was accepted.
  respond = () => null,
} = {}) {
  const calls = [];
  const expected = `Basic ${Buffer.from(`${identifier}:${token}`).toString("base64")}`;

  const reporter = reportedBy ?? { id: userId, type: "user", attributes: { username } };
  const report = (over) => ({
    id: String(over.id),
    type: "report",
    attributes: {
      title: over.title ?? `Finding ${over.id}`,
      state: over.state ?? "resolved",
      created_at: over.created_at ?? "2025-06-01T10:00:00.000Z",
      disclosed_at: over.disclosed_at ?? null,
      cve_ids: over.cve_ids ?? [],
    },
    relationships: {
      reporter: { data: reporter },
      program: { data: { id: "1", attributes: { handle: over.program ?? "acme" } } },
      severity: { data: { id: "1", attributes: { rating: over.severity ?? "high" } } },
    },
  });

  const DEFAULT_REPORTS = [
    report({ id: 2140960, state: "resolved", severity: "critical", program: "xai",
             disclosed_at: "2025-11-02T00:00:00.000Z", cve_ids: ["CVE-2025-1234"] }),
    report({ id: 2140961, state: "resolved", severity: "high", program: "acme" }),
    report({ id: 2140962, state: "triaged", severity: "medium", program: "acme",
             title: "SSRF in the internal metadata proxy" }),
    report({ id: 2140963, state: "duplicate", severity: "low", program: "globex" }),
    // ❗Outside a 5-year window. The lookback is a real boundary, and a fixture
    //   where everything is in range cannot show that it is applied.
    report({ id: 2140900, state: "resolved", severity: "high", program: "oldcorp",
             created_at: "2015-01-01T00:00:00.000Z" }),
  ];

  const mock = await listen(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    calls.push(`${req.method} ${url.pathname}`);
    const json = (status, body) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };

    if (req.headers.authorization !== expected) {
      return json(401, { errors: [{ title: "Unauthorized" }] });
    }

    const page = Number(url.searchParams.get("page[number]") ?? 1);

    if (answered(res, respond({ path: url.pathname }))) return;

    // Shape from the "profile found" example in HackerOne's hacker API docs.
    if (url.pathname === "/v1/hackers/me") {
      return json(200, { data: { id: String(userId), type: "user", attributes: { username } } });
    }
    if (url.pathname === "/v1/hackers/me/reports") {
      return json(200, { data: page === 1 ? (reports ?? DEFAULT_REPORTS) : [] });
    }
    if (url.pathname === "/v1/hackers/payments/earnings") {
      const data =
        earnings ??
        [
          { id: "1", attributes: { amount: "1500.0", currency: "USD" } },
          { id: "2", attributes: { amount: "500.5", currency: "USD" } },
        ];
      return json(200, { data: page === 1 ? data : [] });
    }
    return json(404, { errors: [{ title: "Not found" }] });
  });

  return {
    origin: `${mock.origin}/v1`,
    identifier,
    token,
    username,
    userId,
    calls,
    close: mock.close,
  };
}

/**
 * HackerOne's program API: `/me/programs` and `/reports`, behind Basic auth.
 *
 * `pages` is the report listing, one array of rows per page, linked by whole URLs
 * the way the real one is. `respond` answers first, as in `startGitHub`; its call is
 * `{path, page, url, origin}`, and "drop" cuts the connection.
 */
export async function startH1Program({
  pages = [[]],
  programs = [{ id: "12345", type: "program", attributes: { handle: "kestrel" } }],
  auth = `Basic ${Buffer.from("export-token:s3cr3t-program-token").toString("base64")}`,
  respond = () => null,
} = {}) {
  const calls = [];
  const mock = await listen((req, res) => {
    const origin = `http://${req.headers.host}`;
    const url = new URL(req.url, origin);
    const call = { path: url.pathname, page: Number(url.searchParams.get("page[number]") ?? 1), url, origin };
    calls.push(call);
    const answer = respond(call);
    if (answer === "drop") return req.socket.destroy();
    if (answered(res, answer)) return;
    if (req.headers.authorization !== auth) return answered(res, { status: 401, body: { errors: [{ status: 401 }] } });
    if (call.path === "/v1/me/programs") return answered(res, { body: { data: programs, links: {} } });
    if (call.path !== "/v1/reports") return answered(res, { status: 404, body: { errors: [{ status: 404 }] } });
    if (!url.searchParams.get("filter[program][]")) {
      return answered(res, { status: 400, body: { errors: [{ detail: "The parameter 'filter' is invalid." }] } });
    }
    const next = new URL(url);
    next.searchParams.set("page[number]", String(call.page + 1));
    answered(res, {
      body: { data: pages[call.page - 1] ?? [], links: call.page < pages.length ? { self: url.href, next: next.href } : {} },
    });
  });
  return { ...mock, api: `${mock.origin}/v1`, calls };
}
