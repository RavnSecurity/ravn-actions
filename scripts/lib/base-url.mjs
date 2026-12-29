/**
 * Which Ravn this run talks to.
 *
 * ❗The list ships at the same commit as the collector, so the attested SHA
 * covers it. Adding an environment is a change here, and a new approved SHA.
 *
 * Whole base URLs, matched exactly, rather than host names or a
 * `*.ravnsecurity.io` pattern: one host serves several services, and only this
 * path is the config API.
 */
export const RAVN_BASE_URLS = ["https://apps.ravnsecurity.io/api/reputation"];

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * The base URL to use, or a throw saying why not.
 *
 * `RAVN_DEV_BASE_URL` is for running the script by hand against a local Ravn or
 * a mock. It is loopback only, and refused inside GitHub Actions, where the
 * runner always sets GITHUB_ACTIONS=true. ❗The workflow never sets it, and it
 * must not become a workflow input.
 */
export function resolveBaseUrl(env = process.env) {
  const dev = env.RAVN_DEV_BASE_URL;
  if (dev) {
    if (env.GITHUB_ACTIONS === "true") {
      throw new Error("RAVN_DEV_BASE_URL is for local development and is refused inside GitHub Actions.");
    }
    let url;
    try {
      url = new URL(dev);
    } catch {
      throw new Error(`RAVN_DEV_BASE_URL is not a URL: ${JSON.stringify(dev)}`);
    }
    if (!LOOPBACK.has(url.hostname)) {
      throw new Error(`RAVN_DEV_BASE_URL must be a loopback address, got ${JSON.stringify(url.hostname)}.`);
    }
    return dev.replace(/\/+$/, "");
  }

  const base = (env.RAVN_BASE_URL || "").replace(/\/+$/, "");
  if (!base) throw new Error("RAVN_BASE_URL is empty. Leave the `ravn-base-url` input at its default.");
  if (!RAVN_BASE_URLS.includes(base)) {
    throw new Error(
      `\`ravn-base-url\` is not a Ravn API this collector version talks to: ${JSON.stringify(base)}\n` +
        `  Allowed: ${RAVN_BASE_URLS.join(", ")}\n` +
        "  Remove `ravn-base-url` from your workflow's `with:` block to use the default.",
    );
  }
  return base;
}
