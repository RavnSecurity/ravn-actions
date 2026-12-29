/** export-program.yml: the pin step it shares, what it's allowed to do, and what it calls. */

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { REPO, scratch } from "./helpers.mjs";

const read = (name) => readFileSync(join(REPO, ".github/workflows", name), "utf8");
const source = read("export-program.yml");
const code = (yaml) => yaml.split("\n").filter((l) => !/^\s*#/.test(l));
const lines = code(source);

/** One step, from its name to the next, without the YAML's comments. */
function step(yaml, name) {
  const ls = yaml.split("\n");
  const start = ls.findIndex((l) => l.trim() === `- name: ${name}`);
  assert.ok(start > -1, `no step called ${name}`);
  const length = ls.slice(start + 1).findIndex((l) => /^ {6}(- |#)/.test(l));
  return ls.slice(start, length < 0 ? undefined : start + 1 + length).join("\n").trimEnd();
}
/** The pin step, minus comments outside its script. Those inside it are part of what runs. */
const pin = (yaml) => {
  const [head, script] = step(yaml, "Resolve attested collector SHA (OIDC)").split("        run: |\n");
  return { head: code(head).join("\n"), script };
};

test("the pin step is the one in collect-profile.yml, but for the file it names", () => {
  const ours = pin(source);
  const theirs = pin(read("collect-profile.yml"));
  assert.ok(ours.script.length > 2000);
  assert.equal(ours.script, theirs.script);
  assert.equal(ours.head, theirs.head.replace("workflows/collect-profile.yml@", "workflows/export-program.yml@"));
  assert.match(ours.head, /EXPECT_REF_PREFIX: RavnSecurity\/ravn-actions\/\.github\/workflows\/export-program\.yml@$/m);
});

test("the checkout is the pinned one, checked the same way, before anything of ours runs", () => {
  const name = "Verify the checkout is at the attested commit";
  assert.equal(step(source, name), step(read("collect-profile.yml"), name));
  assert.deepEqual(lines.filter((l) => /^\s*ref:/.test(l)).map((l) => l.trim()), ["ref: ${{ steps.pin.outputs.sha }}"]);
  assert.ok(source.indexOf(`- name: ${name}`) < source.indexOf("node .ravn-actions/"));
});

test("every uses: is a full commit SHA with its version", () => {
  const uses = lines.filter((l) => /(^|[\s{,"'-])uses["']?\s*:/.test(l));
  assert.equal(uses.length, 3);
  for (const l of uses) assert.match(l, /uses: [\w.-]+\/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$/);
});

test("cosign is checked against a SHA-256 before it runs", () => {
  const sign = step(source, "Sign the file");
  assert.match(sign, /COSIGN_SHA256: [0-9a-f]{64}$/m);
  const order = ["curl ", "sha256sum --check --strict", "chmod +x", '"$cosign" attest-blob'].map((s) => sign.indexOf(s));
  assert.ok(order.every((at, i) => at > (order[i - 1] ?? 0)), String(order));
});

/**
 * The signing block as shipped, with a stub `curl` that "downloads" a stub cosign. The
 * stub records its arguments and writes the bundle it was asked for.
 */
async function sign({ sha256 } = {}) {
  const cwd = scratch();
  const [bin, temp] = ["bin", "temp"].map((d) => join(cwd, d));
  mkdirSync(bin);
  mkdirSync(temp);
  const cosign = `#!/usr/bin/env bash
printf '%s\\n' "$@" > "${cwd}/args"
while [ $# -gt 0 ]; do [ "$1" = --bundle ] && echo '{}' > "$2"; shift; done
`;
  writeFileSync(join(cwd, "cosign-stub"), cosign);
  const curl = `#!/usr/bin/env bash
printf '%s\\n' "$@" > "${cwd}/curl-args"
while [ $# -gt 0 ]; do [ "$1" = -o ] && cp "${cwd}/cosign-stub" "$2"; shift; done
`;
  writeFileSync(join(bin, "curl"), curl, { mode: 0o755 });
  writeFileSync(join(cwd, "program-export.json"), "{}");

  const shell = step(source, "Sign the file").split("        run: |\n")[1].replace(/^ {10}/gm, "");
  writeFileSync(join(cwd, "sign.sh"), shell);
  const env = {
    PATH: `${bin}:${process.env.PATH}`,
    RUNNER_TEMP: temp,
    COSIGN_VERSION: "v9.9.9",
    COSIGN_SHA256: sha256 ?? createHash("sha256").update(cosign).digest("hex"),
    BUILDER: "RavnSecurity/ravn-actions/.github/workflows/export-program.yml@abc",
    GITHUB_SERVER_URL: "https://github.com",
    GITHUB_REPOSITORY: "acme/exports",
    GITHUB_REF: "refs/heads/main",
    GITHUB_SHA: "1".repeat(40),
    GITHUB_WORKFLOW_REF: "acme/exports/.github/workflows/run.yml@refs/heads/main",
    GITHUB_RUN_ID: "42",
    GITHUB_RUN_ATTEMPT: "2",
  };
  const r = await new Promise((done) => {
    execFile("bash", ["sign.sh"], { cwd, env }, (err, stdout, stderr) => done({ code: err?.code ?? 0, out: stdout + stderr }));
  });
  const lines = (name) => (existsSync(join(cwd, name)) ? readFileSync(join(cwd, name), "utf8").trimEnd().split("\n") : null);
  return { ...r, temp, args: lines("args"), curl: lines("curl-args") };
}

test("the signing block signs the file with public Sigstore, as this run", async () => {
  const r = await sign();
  assert.equal(r.code, 0, r.out);
  assert.equal(r.curl.at(-1), "https://github.com/sigstore/cosign/releases/download/v9.9.9/cosign-linux-amd64");
  // ❗Exactly these. A flag that skips the log or names another server would go here.
  assert.deepEqual(r.args, [
    "attest-blob",
    "--yes",
    "--type",
    "slsaprovenance1",
    "--predicate",
    join(r.temp, "predicate.json"),
    "--new-bundle-format",
    "--bundle",
    join(r.temp, "signature.json"),
    "--oidc-provider",
    "github-actions",
    "program-export.json",
  ]);
  assert.match(source, /bundle-program\.mjs "\$RUNNER_TEMP\/signature\.json"/);
  assert.deepEqual(JSON.parse(readFileSync(join(r.temp, "predicate.json"), "utf8")), {
    buildDefinition: {
      buildType: "https://actions.github.io/buildtypes/workflow/v1",
      externalParameters: {
        workflow: { ref: "refs/heads/main", repository: "https://github.com/acme/exports", path: ".github/workflows/run.yml" },
      },
      resolvedDependencies: [{ uri: "git+https://github.com/acme/exports@refs/heads/main", digest: { gitCommit: "1".repeat(40) } }],
    },
    runDetails: {
      builder: { id: "https://github.com/RavnSecurity/ravn-actions/.github/workflows/export-program.yml@abc" },
      metadata: { invocationId: "https://github.com/acme/exports/actions/runs/42/attempts/2" },
    },
  });
});

test("a cosign with another SHA-256 never runs", async () => {
  const r = await sign({ sha256: "0".repeat(64) });
  assert.notEqual(r.code, 0);
  assert.equal(r.args, null);
});

test("the job has a time limit", () => {
  assert.match(lines.join("\n"), /^ {4}timeout-minutes: \d+$/m);
});

test("it can write nothing in the repository, and sets nothing it shouldn't", () => {
  const permissions = source.match(/ {4}permissions:\n((?: {6}.*\n)+)/)[1];
  assert.deepEqual(permissions.trim().split("\n").map((l) => l.trim().split(/\s{2,}/)[0]), ["contents: read", "id-token: write"]);
  const text = lines.join("\n");
  assert.ok(!/RAVN_H1_API|RAVN_DEV_BASE_URL|GITHUB_ENV|continue-on-error|always\(\)|set -x/.test(text));
  assert.match(text, /^\s+RAVN_REPO_VISIBILITY: \$\{\{ github\.event\.repository\.visibility \}\}$/m);
});

test("no input or secret is written into a script", () => {
  // Every `run:` line is deeper than its key, so anything interpolated there is code.
  const runs = source.split(/^ {8}run: /m).slice(1).map((s) => s.split(/^ {0,8}\S/m)[0]);
  assert.equal(runs.length, 5);
  for (const r of runs) assert.ok(!r.includes("${{"), r);
});
