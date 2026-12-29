/** collect-profile.yml calls every action at a full commit SHA, and takes the account from the PAT. */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { REPO } from "./helpers.mjs";

const lines = readFileSync(join(REPO, ".github/workflows/collect-profile.yml"), "utf8")
  .split("\n")
  .filter((l) => !/^\s*#/.test(l));

const PINNED = /^\s*(?:-\s+)?uses:\s+[\w.-]+\/[\w./-]+@[0-9a-f]{40}\s+# v\d+\.\d+\.\d+$/;
/** Every line with a `uses` key, however it is quoted or nested, that is not a full-SHA pin. */
const floating = (ls) => ls.filter((l) => /(^|[\s{,"'-])uses["']?\s*:/.test(l) && !PINNED.test(l));

test("every uses: in collect-profile.yml is a full commit SHA with its version", () => {
  assert.equal(lines.filter((l) => PINNED.test(l)).length, 4, "expected four pinned actions");
  assert.deepEqual(floating(lines), []);
});

test("the pin check rejects what it is there to reject", () => {
  const sha = "a".repeat(40);
  const bad = [
    "        uses: actions/checkout@v4",
    "      - uses: actions/checkout@main # v4.4.0",
    "      - uses: actions/checkout@11d5960 # v4.4.0",
    `      - uses: actions/checkout@${sha}`,
    '      - "uses": actions/checkout@v4',
    "      - { uses: actions/checkout@v4 }",
    "      - uses: docker://alpine:3",
  ];
  assert.deepEqual(floating(bad), bad);
  assert.deepEqual(floating([`      - uses: actions/checkout@${sha} # v4.4.0`]), []);
});

test("RAVN_READONLY_TOKEN is required, and nothing stands in for it", () => {
  const text = lines.join("\n");
  assert.match(text, /RAVN_READONLY_TOKEN:\n\s+description:[\s\S]*?required: true\n\s+H1_API_IDENTIFIER:/);
  assert.match(text, /^\s+RAVN_TOKEN: \$\{\{ secrets\.RAVN_READONLY_TOKEN \}\}$/m);
  assert.ok(!/github\.(token|actor)|secrets\.GITHUB_TOKEN/.test(text));
});

test("the workflow never sets where the collectors read from", () => {
  assert.ok(!/RAVN_(H1|GITHUB)_API|GITHUB_ENV/.test(lines.join("\n")));
});

test("both collectors are told the repository's visibility by GitHub, and by nothing else", () => {
  const set = lines.filter((l) => l.includes("RAVN_REPO_VISIBILITY"));
  assert.equal(set.length, 2);
  for (const l of set) assert.match(l, /^\s+RAVN_REPO_VISIBILITY: \$\{\{ github\.event\.repository\.visibility \}\}$/);
});
