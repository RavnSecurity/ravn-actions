#!/usr/bin/env node
/**
 * Staple `program-export.json` to its signature, as the one file Ravn takes.
 *
 * ❗Checks that the signature is for these exact bytes before writing anything. A
 * mismatch shipped green would only turn up later, as a refusal at Ravn.
 *
 * Usage: node scripts/bundle-program.mjs <sigstore-bundle.json>
 */

import { createHash } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { noteFailure } from "./lib/failure-note.mjs";
import { BUNDLE, bundleText, FILE, mib, tooBig } from "./lib/program-export.mjs";
import { die } from "./lib/ravn-config.mjs";

function stop(...lines) {
  rmSync(FILE, { force: true });
  noteFailure({ message: lines.join("\n") });
  die([...lines, "", "No file was kept."].join("\n"));
}

const text = readFileSync(FILE, "utf8");
const sha256 = createHash("sha256").update(text).digest("hex");

let attestation;
let signed;
try {
  attestation = JSON.parse(readFileSync(process.argv[2], "utf8"));
  const { payload, payloadType } = attestation.dsseEnvelope;
  if (payloadType !== "application/vnd.in-toto+json") throw new Error("not an in-toto statement");
  signed = JSON.parse(Buffer.from(payload, "base64").toString("utf8")).subject.map((s) => s.digest.sha256);
} catch (e) {
  stop("The signing step left something that isn't a signed statement.", `${e.name}: ${e.message}`);
}
if (signed.length !== 1 || signed[0] !== sha256) {
  stop("The signature is for a different file.", `signed: ${signed.join(", ")}`, `file:   ${sha256}`);
}

const { facts } = JSON.parse(text);
const bundle = bundleText(text, attestation);
const bundleBytes = Buffer.byteLength(bundle);
const over = tooBig({
  fileBytes: Buffer.byteLength(text),
  bundleBytes,
  reports: facts.report.length,
  titles: facts.report.some((r) => "title" in r),
});
if (over) stop(...over);

writeFileSync(BUNDLE, bundle);
console.log(`Signed, and the signature matches the file (sha256 ${sha256}).`);
console.log(`${BUNDLE}: ${mib(bundleBytes)}`);
