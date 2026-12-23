// Refuse to run the browser test against the wrong servers.
//
// The test changes backend state (it starts simulations and approves actions). Two mistakes would
// send that traffic to a developer's own running servers:
//
// 1. Pointing the test at the development ports. Outside CI, the API port 8000 and the Vite dev
//    port 5173 are refused unless ARGOS_E2E_ALLOW_DEV_PORTS=1 is set deliberately.
// 2. Serving a UI built for a different API. The built bundle has its API base compiled in
//    (VITE_API_URL, default http://127.0.0.1:8000); if it is not the API under test, the page's
//    own requests go elsewhere. The guard reads the served bundle and refuses on a mismatch.

const DEV_PORTS = new Set(["8000", "5173"]);

function port(url) {
  const parsed = new URL(url);
  return parsed.port || (parsed.protocol === "https:" ? "443" : "80");
}

export function refuseDevPorts(api, ui, env = process.env) {
  if (env.CI || env.ARGOS_E2E_ALLOW_DEV_PORTS === "1") return;
  for (const [name, url] of [
    ["ARGOS_API_URL", api],
    ["ARGOS_UI_URL", ui],
  ]) {
    if (DEV_PORTS.has(port(url))) {
      throw new Error(
        `${name}=${url} uses a development port (${port(url)}). Run a separate API and UI for the ` +
          "test (e.g. API on 8010, UI on 4173), or set ARGOS_E2E_ALLOW_DEV_PORTS=1 deliberately.",
      );
    }
  }
}

export async function refuseMismatchedBundle(api, ui, fetchImpl = fetch) {
  const html = await (await fetchImpl(`${ui}/`)).text();
  const scripts = [...html.matchAll(/<script[^>]+src="([^"]+\.js)"/g)].map((m) => m[1]);
  if (scripts.length === 0) throw new Error(`no script bundle found at ${ui}/`);
  for (const src of scripts) {
    const code = await (await fetchImpl(new URL(src, `${ui}/`).href)).text();
    if (code.includes(api)) return;
  }
  throw new Error(
    `the UI at ${ui} was not built for the API under test (${api}); its requests would go ` +
      `elsewhere. Rebuild with VITE_API_URL=${api} npm run build.`,
  );
}

export async function guardTargets(api, ui) {
  refuseDevPorts(api, ui);
  await refuseMismatchedBundle(api, ui);
}
