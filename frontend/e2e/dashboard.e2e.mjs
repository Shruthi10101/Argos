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
  page.setDefaultTimeout(7500);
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
    results.push(`FAIL ${name}: ${err instanceof Error ? err.stack : err}`);
  } finally {
    await context.close();
  }
}

const attack = { scenario_id: "brute_force_c2", seed: 7 };
const start = async (config = attack) => (await otherClient("/api/simulations", config)).body;
const route = (id, tab = "investigation") => UI + "/#/incident/" + id + "/" + tab;
const button = (page, name) => page.getByRole("button", { name, exact: true });
const tab = (page, name) =>
  page
    .locator(".tabs a")
    .filter({ hasText: new RegExp(name, "i") })
    .click();
const action = (page, target) => page.locator(".action").filter({ hasText: target }).last();
const state = (page, value) => page.locator(".badges").getByText(new RegExp(value, "i")).waitFor();
const runInUi = async (page, scenario, seed) => {
  await page.getByRole("link", { name: "Simulation", exact: true }).click();
  await page.getByRole("radio", { name: new RegExp(scenario, "i") }).check();
  await page.getByPlaceholder(/seed/).fill(String(seed));
  await button(page, "Run simulation").click();
  await page
    .locator(".sim-info")
    .filter({ hasText: "seed " + seed })
    .waitFor();
};
async function confirm(page, label) {
  const submit = page.locator("dialog .primary");
  await page.getByPlaceholder("your name").fill("Reviewer");
  assert.equal(await submit.innerText(), label);
  await submit.click();
  await page.locator("dialog").waitFor({ state: "hidden" });
}
const capture = async (page, name) => {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  await page.mouse.move(0, 0);
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: SHOTS + "/" + name + ".png", animations: "disabled" });
};

await scenario("graph selection is cleared when a new simulation replaces the incident", async (page) => {
  await page.goto(UI + "/#/incidents");
  await runInUi(page, "Brute force", 7);
  await state(page, "malicious");
  await button(page, "Network").click();
  await page
    .locator(".react-flow__node")
    .filter({ hasText: "First-seen external destination " + C2 })
    .click();
  await page
    .locator(".graph-detail")
    .getByText("First-seen external destination " + C2)
    .waitFor();
  await runInUi(page, "Admin mistypes", 11);
  await state(page, "benign");
  await button(page, "Network").click();
  await page.locator(".react-flow__node").first().waitFor();
  const text = await page.locator(".graph-detail").innerText();
  assert.ok(!text.includes(C2));
  assert.match(text, /Click a node or edge/);
  await page.locator(".toggle input").uncheck();
  await page.locator(".kind-event").first().waitFor({ state: "detached" });
});

await scenario("refresh picks up a simulation another client started", async (page) => {
  await start();
  await page.goto(UI + "/#/incidents");
  await page
    .locator("button.summary")
    .getByText(/malicious/)
    .waitFor();
  await start({ scenario_id: "background_only", seed: 3 });
  await button(page, "Refresh").click();
  await page.getByText("No incidents in this run").waitFor();
  assert.match(await page.locator(".sim-info").innerText(), /seed 3/);
  assert.equal(await page.locator(".selected").count(), 0);
});

await scenario("a slow response for a replaced incident does not overwrite the current one", async (page) => {
  await start();
  await page.goto(UI + "/#/incidents");
  await page.locator("button.summary").waitFor();
  let release, ready;
  const gate = new Promise((resolve) => (release = resolve)),
    held = new Promise((resolve) => (ready = resolve));
  await page.route(
    "**/api/incidents/*",
    async (r) => {
      const response = await r.fetch();
      ready();
      await gate;
      await r.fulfill({ response });
    },
    { times: 1 },
  );
  await button(page, "Refresh").click();
  await held;
  await start({ scenario_id: "admin_typo_lookalike", seed: 7 });
  await button(page, "Refresh").click();
  await page
    .locator("button.summary")
    .getByText(/● benign/)
    .waitFor();
  release();
  await page.waitForTimeout(500);
  assert.doesNotMatch(await page.locator("button.summary").innerText(), /malicious/i);
});

await scenario("an approval prepared for a replaced simulation is refused", async (page) => {
  const s = await start();
  await page.goto(route(s.incident_ids[0], "response"));
  await action(page, C2).getByText("Approve & run").click();
  await page.getByPlaceholder("your name").fill("Reviewer");
  const rerun = await start();
  assert.notEqual(s.generation_id, rerun.generation_id);
  await page.locator("dialog .primary").click();
  await page.getByText("This simulation was replaced").waitFor();
  const { body } = await otherClient("/api/incidents/" + rerun.incident_ids[0]);
  assert.ok(body.actions.every((a) => a.status === "proposed"));
  await button(page, "Go to current incidents").click();
  await page.locator("button.summary").waitFor();
});

await scenario(
  "navigation, keyboard evidence, citations, panel controls and 1280px inspector",
  async (page) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await start();
    await page.goto(UI);
    await page
      .getByText(/Prerecorded simulation · seed/)
      .first()
      .waitFor();
    await capture(page, "landing-1440");
    await page.getByRole("link", { name: "Launch workspace" }).first().click();
    await page.getByRole("link", { name: /Open investigation/ }).waitFor();
    await capture(page, "incidents-1440");
    await page.getByRole("link", { name: /Open investigation/ }).click();
    await state(page, "malicious");
    const detail = (await otherClient("/api/incidents/" + page.url().split("/").at(-2))).body;
    assert.equal(await page.locator(".marking").count(), detail.incident.event_ids.length);
    assert.equal(await page.locator(".brackets button").count(), detail.detections.length);
    await capture(page, "ledger-1440");
    await page.setViewportSize({ width: 1280, height: 800 });
    const mark = page.locator(".marking.success").first();
    await mark.focus();
    await page.keyboard.press("Enter");
    const inspector = page.locator(".inspector");
    await inspector.getByText("Original log line").waitFor();
    const log = await inspector.locator("pre").innerText();
    assert.ok(detail.events.some((e) => e.metadata.original === log));
    await capture(page, "inspector-1280");
    assert.ok(
      await inspector.evaluate(
        (e) => e.getBoundingClientRect().bottom <= innerHeight && e.clientHeight > 400,
      ),
    );
    await inspector.getByText(/Relationships/).click();
    await inspector.getByText("CITES").first().waitFor();
    await button(page, "Raw JSON").click();
    assert.ok(JSON.parse(await inspector.locator("pre").innerText()).event_id);
    await button(page, "Expand inspector").click();
    await button(page, "Shrink inspector").click();
    await page.keyboard.press("Escape");
    await inspector.waitFor({ state: "hidden" });
    await button(page, "Toggle hypotheses").click();
    await button(page, "Show hypotheses").click();
    await page.locator(".hyp .chip").first().click();
    await button(page, "Next citation").click();
    await button(page, "Close inspector").click();
    await button(page, "List").click();
    await page.getByLabel("Search events").fill("LOGIN_SUCCESS");
    assert.equal(await page.locator(".eventrow").count(), 1);
    await page.locator(".eventrow").click();
    await inspector.getByText("Original log line").waitFor();
  },
);

await scenario(
  "named approval, failed containment, reopening, resolution, timeline and audit",
  async (page) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    const s = await start(),
      id = s.incident_ids[0];
    await page.goto(route(id));
    await button(page, "Review response →").click();
    const verify = page.getByRole("button", { name: /Verify containment/ });
    assert.ok(await verify.isDisabled());
    await action(page, "185.220.101.45").getByText("Approve & run").click();
    assert.ok(await page.locator("dialog .primary").isDisabled());
    await confirm(page, "Approve & run (simulated)");
    await verify.click();
    await page.getByText(/Verification failed, incident reopened/).waitFor();
    const first = (await otherClient("/api/incidents/" + id)).body;
    assert.equal(first.verifications[0].passed, false);
    assert.ok(first.audit.some((a) => a.after === "reopened"));
    assert.equal(first.verifications[0].action_outcomes[0].outcome, "unverified");
    await action(page, C2).getByText("Approve & run").click();
    await page.locator(".response").evaluate((e) => (e.scrollTop = 0));
    await capture(page, "approval-1280");
    await confirm(page, "Approve & run (simulated)");
    await verify.click();
    await page.getByText(/Verification passed/).waitFor();
    const final = (await otherClient("/api/incidents/" + id)).body;
    assert.equal(final.incident.status, "resolved");
    assert.equal(final.actions.find((a) => a.target === C2).status, "verified");
    assert.equal(await page.locator(".action .primary").count(), 0);
    await page.waitForFunction(() => document.querySelector(".response")?.scrollTop === 0);
    await capture(page, "resolution-1280");
    await tab(page, "timeline");
    const approvals = page.locator(".timeline aside button").filter({ hasText: "approved ·" });
    await approvals.first().click();
    assert.equal(await approvals.count(), 2);
    await page.locator(".eventrow:focus").filter({ hasText: "approved ·" }).waitFor();
    await page.locator(".eventrow:focus").waitFor();
    await button(page, "Verification").click();
    assert.equal(await page.locator(".eventrow").count(), 2);
    await tab(page, "audit");
    await page.locator(".audit details").first().waitFor();
    assert.equal(await page.locator(".audit details").count(), Math.min(50, final.audit.length));
  },
);

await scenario("mobile evidence, rejection and reconsideration with a separate approval", async (page) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const s = await start(),
    id = s.incident_ids[0];
  await page.goto(UI + "/#/incidents");
  await page.locator("button.summary").click();
  await state(page, "malicious");
  await capture(page, "hypotheses-390");
  await tab(page, "evidence");
  await page.locator(".vertical .chip").first().waitFor();
  await capture(page, "ledger-390");
  await page.locator(".vertical .chip").first().click();
  await button(page, "Close inspector").click();
  await tab(page, "response");
  await action(page, C2).getByText("Reject").click();
  await confirm(page, "Confirm rejection");
  await action(page, C2)
    .getByText(/rejected/)
    .waitFor();
  await button(page, "+ Propose an action").click();
  await page.getByPlaceholder("IP address or account").fill(C2);
  await confirm(page, "Propose");
  await action(page, C2).getByText("Approve & run").click();
  await capture(page, "decision-390");
  await confirm(page, "Approve & run (simulated)");
  const attempts = (await otherClient("/api/incidents/" + id)).body.actions.filter((a) => a.target === C2);
  assert.deepEqual(
    attempts.map((a) => a.status),
    ["rejected", "executed"],
  );
  assert.equal(attempts[1].supersedes, attempts[0].action_id);
  assert.ok(await page.locator(".body").evaluate((e) => e.scrollWidth <= e.clientWidth));
});

await scenario(
  "log analysis is deterministic by default and does not mutate the simulation",
  async (page) => {
    const s = await start();
    await page.goto(UI + "/#/logs");
    const req = page.waitForRequest((r) => r.url().endsWith("/analyze") && r.method() === "POST");
    await button(page, "Analyze").click();
    assert.equal((await req).postDataJSON().llm_narrative, false);
    await page.getByText("Template summary · no LLM used").waitFor();
    assert.equal((await otherClient("/api/simulations/current")).body.generation_id, s.generation_id);
  },
);
await scenario(
  "large ledger groups repetitions, bounds columns and pages the accessible list",
  async (page) => {
    // Test-only expansion of captured events. Production reads the unmodified API.
    const s = await start(),
      id = s.incident_ids[0],
      path = "/api/incidents/" + id;
    const detail = (await otherClient(path)).body,
      graph = (await otherClient(path + "/graph")).body;
    const source = detail.events[0],
      links = graph.edges.filter((e) => e.source === source.event_id);
    const copies = Array.from({ length: 420 }, (_, i) => ({ ...source, event_id: "repeat-" + i }));
    detail.events = [...copies, ...detail.events];
    graph.edges.push(
      ...copies.flatMap((e) =>
        links.map((l) => ({ ...l, source: e.event_id, id: e.event_id + l.id, event_ids: [e.event_id] })),
      ),
    );
    await page.route("**" + path, (route) =>
      route.fulfill({ json: detail, headers: { "access-control-allow-origin": "*" } }),
    );
    await page.route("**" + path + "/graph", (route) =>
      route.fulfill({ json: graph, headers: { "access-control-allow-origin": "*" } }),
    );
    await page.goto(route(id));
    await button(page, "Ungroup").waitFor();
    assert.ok((await page.locator(".marking").count()) < 36);
    await button(page, "Ungroup").click();
    assert.equal(await page.locator(".marking").count(), 36);
    await button(page, "Next").click();
    await page.locator(".marking").first().click();
    await button(page, "Raw JSON").click();
    assert.equal(JSON.parse(await page.locator(".inspector pre").innerText()).event_id, "repeat-36");
    await button(page, "Close inspector").click();
    await button(page, "List").click();
    assert.equal(await page.locator(".eventrow").count(), 40);
    await page.getByLabel("Search events").fill("repeat-419");
    assert.equal(await page.locator(".eventrow").count(), 1);
  },
);
await browser.close();
console.log(results.join("\n"));
if (results.some((r) => r.startsWith("FAIL"))) process.exit(1);
