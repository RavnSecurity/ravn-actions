/** export-program.yml: the pin step it shares, what it's allowed to do, and what it calls. */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { REPO } from "./helpers.mjs";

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
