/**
 * What a run sends back to Ravn: the signed file, or why there isn't one.
 * ADR security-005 D17.
 */

import { mintOidcToken } from "./ravn-config.mjs";
import { retryAfterMs } from "./retry-after.mjs";

/** ❗D17's list, and nothing else. No other answer changes by asking again. */
const SEND_AGAIN = new Set([429, 500, 503]);

const seconds = (ms) => `${Math.ceil(ms / 1000)} second(s)`;
const throwing = (msg) => {
  throw new Error(msg);
};

/**
 * POST to Ravn as this run, sending again only when D17 says to.
 *
 * Returns the last answer, and never throws or ends the run:
 *   - `status`: its HTTP status, or 0 when there was none. `why` then says what happened.
 *   - `body`: its JSON object, or null.
 *   - `lost`: whether any try was sent and never answered. ❗It may have arrived.
 *   - `tries`, and `tooLong` when Ravn asked for a longer wait than `maxWaitMs`.
 *
 * ❗Each try gets a new token. The waits can outlast one.
 */
export async function sendToRavn(url, {
  jobId,
  body,
  waits,
  timeoutMs,
  maxWaitMs,
  log = console.log,
  mint = () => mintOidcToken({ fail: throwing }),
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
}) {
  let lost = false;
  for (let tries = 1; ; tries++) {
    let token;
    try {
      token = await mint();
    } catch (e) {
      return { status: 0, body: null, why: e.message, lost, tries };
    }

    let answer;
    let asked = null;
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, Accept: "application/json", "Ravn-Job": jobId },
        body,
        // The file goes to the listed URL itself, so a redirect is not followed.
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });
      const text = await res.text();
      asked = retryAfterMs(res.headers.get("retry-after"));
      answer = { status: res.status, body: jsonObject(text) };
    } catch (e) {
      lost = true;
      const why =
        e.name === "TimeoutError" ? `no answer in ${seconds(timeoutMs)}` : (e.cause?.code ?? e.cause?.message ?? e.message);
      answer = { status: 0, body: null, why: `The connection to Ravn failed (${why}).` };
    }

    const again = answer.status === 0 || SEND_AGAIN.has(answer.status);
    const wait = asked ?? waits[tries - 1];
    if (!again || tries > waits.length) return { ...answer, lost, tries };
    // ❗Not shortened: Ravn said when to come back, and sooner gets the same answer.
    if (wait > maxWaitMs) return { ...answer, lost, tries, tooLong: seconds(wait) };
    log(`${answer.why ?? `Ravn answered HTTP ${answer.status}${codeOf(answer.body)}.`} Sending it again in ${seconds(wait)}.`);
    await sleep(wait);
  }
}

function jsonObject(text) {
  try {
    const v = JSON.parse(text);
    return typeof v === "object" && v !== null && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

/** Ravn's code for an answer as ` (code)`, or nothing. */
export const codeOf = (body) => (/^[\w-]{1,60}$/.test(body?.code ?? "") ? ` (${body.code})` : "");
