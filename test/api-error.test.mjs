/** What an API's own message has to pass before it is printed. */

import assert from "node:assert/strict";
import test from "node:test";
import { printable } from "../scripts/lib/api-error.mjs";

test("an ordinary message is printed as it is", () => {
  const said = "Requires authentication. Authenticate with HTTP Basic authentication.";
  assert.equal(printable(said, ["s3cret"]), said);
});

test("a message with a credential in it is withheld whole", () => {
  for (const said of [
    "no such token: s3cret",
    "bad ghp_abc123",
    "bad github_pat_11AB_cd",
    "bad gho_abc",
    `${"x".repeat(295)} s3cret`,
    // URL-encoded, once and twice, whole or in part.
    "https://x.test/?t=s3cret%2Btail",
    "GET /?t=%73%33cret",
    "GET /?next=%2F%3Ft%3D%2573%2533cret",
    "GET /?t%3Dghp%5Fabc123",
    "GET /?a=%20ghp_abc123",
  ]) {
    assert.equal(printable(said, ["s3cret"]), "(message withheld: it contains a credential)");
  }
});

test("a message cannot start a line, or a runner command", () => {
  assert.equal(printable("a\r\n::error::b\u001b[31m ##[error]c"), "a ::error::b [31m ## [error]c");
});

test("a long message is cut, and nothing is null", () => {
  assert.equal(printable("y".repeat(1000)).length, 301);
  for (const none of [undefined, null, {}, 7, "", " \n "]) assert.equal(printable(none), null);
});

test("a secret with characters a URL must encode is withheld in either form", () => {
  const secret = "ab+/cd==";
  for (const form of [secret, encodeURIComponent(secret), encodeURIComponent(encodeURIComponent(secret))]) {
    assert.match(printable(`bad token ${form}`, [secret]), /withheld/);
  }
});

test("a message with a stray percent sign is still printed", () => {
  assert.equal(printable("100% of quota used, 5%zz", ["s3cret"]), "100% of quota used, 5%zz");
});
