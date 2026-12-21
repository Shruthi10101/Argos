// Browser regression test for the investigation dashboard (review finding M1 of PR #4).
//
// Needs the API (default http://127.0.0.1:8000) and the built UI (default http://127.0.0.1:4173,
// e.g. `npm run build && npx vite preview --port 4173 --strictPort`) running, and Google Chrome
// installed (playwright-core drives the system Chrome; it downloads no browser).
//
//   ARGOS_API_URL=... ARGOS_UI_URL=... npm run e2e
//
// Every scenario here talks to the simulated backend only; no paid service is involved.
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { chromium } from "playwright-core";

const API = (process.env.ARGOS_API_URL ?? "http://127.0.0.1:8000").replace(/\/$/, "");
const UI = (process.env.ARGOS_UI_URL ?? "http://127.0.0.1:4173").replace(/\/$/, "");
const SHOTS = process.env.ARGOS_E2E_SHOTS; // optional screenshot directory
const C2 = "91.234.33.20";

// A second API client, standing in for another analyst using the same backend.
async function otherClient(path, body) {
  const response = await fetch(`${API}${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

const browser = await chromium.launch({ channel: "chrome", headless: true });
const results = [];

async function scenario(name, run) {
  const context = await browser.newContext({ viewport: { width: 1600, height: 1100 } });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => {
    // Failed requests (404 before a simulation exists, 409 for a refused stale command) are
    // expected and handled by the UI; anything else is a bug.
    if (m.type() === "error" && !m.text().startsWith("Failed to load resource")) errors.push(m.text());
  });
  try {
    await run(page);
    assert.deepEqual(errors, [], "browser console errors");
    results.push(`PASS ${name}`);
  } catch (err) {
    if (SHOTS) {
      mkdirSync(SHOTS, { recursive: true });
      await page.screenshot({ path: `${SHOTS}/${name.replace(/\W+/g, "-")}.png`, fullPage: true });
    }
    results.push(`FAIL ${name}: ${err instanceof Error ? err.message : err}`);
  } finally {
    await context.close();
  }
}

// Selectors use class names and visible text only, so the same test runs against older builds.
const graphDetail = (page) => page.locator(".graph-detail");
const simInfo = (page) => page.locator(".sim-info");
const verdictBadge = (page) => page.locator(".incident-head .badges");
const actionCard = (page, text) => page.locator(".action", { hasText: text });
const runInUi = async (page, scenarioId, seed) => {
  await page.locator(".sidebar select").selectOption(scenarioId);
  await page.getByPlaceholder(/seed/).fill(String(seed));
  await page.getByRole("button", { name: /Run scenario/ }).click();
  await simInfo(page).getByText(`(seed ${seed})`).waitFor();
};

await scenario("graph selection is cleared when a new simulation replaces the incident", async (page) => {
  await page.goto(UI);
  await runInUi(page, "brute_force_c2", 7);
  await verdictBadge(page).getByText("verdict: malicious").waitFor();
  await page.locator(".react-flow__node").first().waitFor();
  await page.locator(".react-flow__node", { hasText: `First-seen external destination ${C2}` }).click();
  await graphDetail(page).getByText(`First-seen external destination ${C2}`).waitFor();

  await runInUi(page, "admin_typo_lookalike", 11);
  await verdictBadge(page).getByText("verdict: benign").waitFor();
  await page.locator(".react-flow__node").first().waitFor();
  const text = await graphDetail(page).innerText();
  assert.ok(!text.includes(C2), `inspector still shows the previous incident: ${text}`);
  assert.match(text, /Click a node or edge/);
});

await scenario("refresh picks up a simulation another client started", async (page) => {
  await otherClient("/api/simulations", { scenario_id: "brute_force_c2", seed: 7 });
  await page.goto(UI);
  await verdictBadge(page).getByText("verdict: malicious").waitFor();
  await simInfo(page).getByText("(seed 7)").waitFor();

  await otherClient("/api/simulations", { scenario_id: "background_only", seed: 3 });
  await page.getByRole("button", { name: "Refresh" }).click();
  await page.getByText("No detections: nothing to investigate.").waitFor();
  await page.waitForTimeout(500);
  assert.equal(await page.locator(".incident").count(), 0, "a stale incident is still displayed");
  assert.match(await simInfo(page).innerText(), /seed 3\)/, "simulation metadata was not refreshed");
});

await scenario("a slow response for a replaced incident does not overwrite the current one", async (page) => {
  const first = await otherClient("/api/simulations", { scenario_id: "brute_force_c2", seed: 7 });
  const staleIncident = first.body.incident_ids[0];
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  let held = false;
  await page.route(`**/api/incidents/${staleIncident}`, async (route) => {
    if (held) return route.continue();
    held = true;
    const response = await route.fetch(); // the attack incident, fetched now...
    await gate; // ...but delivered only after the newer simulation is on screen
    await route.fulfill({ response });
  });
  await page.goto(UI);
  await simInfo(page).getByText("(seed 7)").waitFor();

  await otherClient("/api/simulations", { scenario_id: "admin_typo_lookalike", seed: 7 });
  await page.getByRole("button", { name: "Refresh" }).click();
  await verdictBadge(page).getByText("verdict: benign").waitFor();
  release();
  await page.waitForTimeout(500);
  await verdictBadge(page).getByText("verdict: benign").waitFor();
  assert.equal(await page.getByText("verdict: malicious").count(), 0, "stale incident overwrote the view");
});

await scenario("an approval prepared for a replaced simulation is refused", async (page) => {
  await otherClient("/api/simulations", { scenario_id: "brute_force_c2", seed: 7 });
  await page.goto(UI);
  await verdictBadge(page).getByText("verdict: malicious").waitFor();
  await page.getByPlaceholder("your name").fill("dana");

  // Another client restarts the same scenario and seed: same action IDs, new generation.
  const rerun = await otherClient("/api/simulations", { scenario_id: "brute_force_c2", seed: 7 });
  await actionCard(page, `block ip ${C2}`).getByRole("button", { name: /Approve/ }).click();
  await page.locator(".message", { hasText: "replaced" }).waitFor();

  const incident = await otherClient(`/api/incidents/${rerun.body.incident_ids[0]}`);
  assert.equal(incident.body.generation_id, rerun.body.generation_id);
  assert.ok(
    incident.body.actions.every((a) => a.status === "proposed"),
    "the stale approval executed an action in the new run",
  );
});

await browser.close();
console.log(results.join("\n"));
if (results.some((r) => r.startsWith("FAIL"))) process.exit(1);
