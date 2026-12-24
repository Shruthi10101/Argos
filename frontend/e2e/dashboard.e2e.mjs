// Browser regression test for the investigation dashboard (review finding M1 of PR #4).
//
// Needs the API (default http://127.0.0.1:8000) and the built UI (default http://127.0.0.1:4173,
// e.g. `npm run build && npx vite preview --port 4173 --strictPort`) running, and Google Chrome
// installed (playwright-core drives the system Chrome; it downloads no browser).
//
//   ARGOS_API_URL=... ARGOS_UI_URL=... npm run e2e
//
// Locally, use ports other than the dev servers' and build the UI for the test API, e.g.
// `VITE_API_URL=http://127.0.0.1:8010 npm run build`; target-guard.mjs refuses otherwise.
//
// Every scenario here talks to the simulated backend only; no paid service is involved.
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { chromium } from "playwright-core";
import { guardTargets } from "./target-guard.mjs";

const API = (process.env.ARGOS_API_URL ?? "http://127.0.0.1:8000").replace(/\/$/, "");
const UI = (process.env.ARGOS_UI_URL ?? "http://127.0.0.1:4173").replace(/\/$/, "");
const SHOTS = process.env.ARGOS_E2E_SHOTS; // optional screenshot directory
const ONLY = process.env.ARGOS_E2E_ONLY && new RegExp(process.env.ARGOS_E2E_ONLY, "i"); // optional name filter
const C2 = "91.234.33.20";

await guardTargets(API, UI); // never drive a developer's own servers (target-guard.mjs)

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
  if (ONLY && !ONLY.test(name)) return;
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
      .getByText(/Prerecorded simulation · not live/)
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
await scenario(
  "MacBook Air sizes fold hypotheses so the ledger stays whole beside the inspector",
  async (page) => {
    const s = await start(),
      id = s.incident_ids[0];
    for (const [width, height, folds] of [
      [1440, 760, true],
      [1280, 720, true],
      [1920, 1080, false],
    ]) {
      const size = width + "x" + height;
      await page.setViewportSize({ width, height });
      await page.goto(route(id));
      await page.locator(".panels > .hyp").waitFor();
      await page.locator(".marking.success").first().click();
      await page.locator(".inspector").getByText("Original log line").waitFor();
      assert.equal(await page.locator(".panels > .fold").count(), folds ? 1 : 0, size + " fold");
      if (folds) await capture(page, "inspector-" + size);
      const geo = await page.evaluate(() => {
        const scroll = document.querySelector(".ledger .scroll"),
          side = document.querySelector(".side").getBoundingClientRect();
        return {
          overflow: scroll.scrollWidth - scroll.clientWidth,
          left: side.left,
          right: side.right,
          bottom: side.bottom,
          targets: [...document.querySelectorAll(".targets button")].map(
            (b) => b.getBoundingClientRect().right,
          ),
        };
      });
      assert.ok(geo.overflow <= 1, size + " ledger scrolls sideways by " + geo.overflow + "px");
      assert.ok(geo.targets.length > 0, size + " response column rendered");
      assert.ok(
        geo.targets.every((r) => r <= geo.left),
        size + " response column hidden under the inspector",
      );
      assert.ok(geo.right <= width && geo.bottom <= height, size + " inspector off screen");
      await page.keyboard.press("Escape");
      await page.locator(".panels > .hyp").waitFor();
    }
    // An explicit choice wins over the automatic fold, and survives reopening the inspector.
    await page.setViewportSize({ width: 1440, height: 760 });
    await page.locator(".marking.success").first().click();
    await page.getByRole("button", { name: /^Show hypotheses/ }).click();
    await page.locator(".panels > .hyp").waitFor();
    assert.equal(await page.locator(".inspector").count(), 1);
    await button(page, "Close inspector").click();
    await page.locator(".marking.success").first().click();
    assert.equal(await page.locator(".panels > .hyp").count(), 1);
  },
);

await scenario(
  "selecting evidence dims the rest and detection labels come from the backend",
  async (page) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    const s = await start(),
      id = s.incident_ids[0];
    const detail = (await otherClient("/api/incidents/" + id)).body;
    await page.goto(route(id));
    await state(page, "malicious");
    const brackets = page.locator(".brackets button");
    for (const det of detail.detections)
      assert.equal(await brackets.filter({ hasText: det.title }).count(), 1, det.title);
    // Keyboard focus shows the bracket's tooltip.
    await brackets.first().focus();
    await brackets.first().getByRole("tooltip").waitFor({ state: "visible" });
    await page.locator(".marking.success").first().click();
    await button(page, "Raw JSON").click();
    const focused = JSON.parse(await page.locator(".inspector pre").innerText()).event_id;
    await page.mouse.move(0, 0);
    await page.locator(".matrix.focused").waitFor();
    const opacity = (locator) => locator.evaluate((e) => Number(getComputedStyle(e).opacity));
    assert.equal(await opacity(page.locator(".marking.current")), 1);
    assert.ok((await opacity(page.locator(".marking:not(.current)").first())) < 1);
    const citing = detail.detections.filter((d) => d.event_ids.includes(focused));
    assert.equal(await page.locator(".brackets button.lit").count(), citing.length);
    if (citing.length < detail.detections.length)
      assert.ok((await opacity(page.locator(".brackets button:not(.lit)").first())) < 1);
    // At 1440px the hypotheses fold beside the inspector; the rail still says how many checks cite it.
    const cites = detail.hypotheses.flatMap((h) => h.predicates).filter((p) => p.event_ids.includes(focused));
    await page
      .locator(".fold")
      .getByText(cites.length + " cite this event")
      .waitFor();
    await page
      .getByRole("button", { name: "Show hypotheses, " + cites.length + " checks cite this event" })
      .click();
    const checks = detail.hypotheses[0].predicates.filter((p) => p.event_ids.includes(focused));
    assert.equal(await page.locator(".hyp .check.highlight").count(), checks.length);
    await button(page, "Close inspector").click();
    await page.locator(".matrix.focused").waitFor({ state: "detached" });
  },
);

await scenario("network nodes and their event citations open the inspector", async (page) => {
  await page.setViewportSize({ width: 1440, height: 760 });
  const s = await start(),
    id = s.incident_ids[0];
  const detail = (await otherClient("/api/incidents/" + id)).body;
  await page.goto(route(id));
  await button(page, "Network").click();
  await page.locator(".react-flow__node.kind-event").first().click();
  const inspector = page.locator(".inspector");
  await inspector.getByText("Original log line").waitFor();
  const log = await inspector.locator("pre").innerText();
  assert.ok(detail.events.some((e) => e.metadata.original === log));
  await button(page, "Close inspector").click();
  await inspector.waitFor({ state: "hidden" });
  const det = detail.detections.at(-1);
  await page
    .locator(".react-flow__node.kind-detection")
    .filter({ hasText: det.title.slice(0, 20) })
    .click();
  const about = page.locator(".graph-detail");
  await about.getByText(det.title).waitFor();
  assert.match(await about.innerText(), /^detection/);
  assert.equal(await inspector.count(), 0, "a detection node is described, not inspected as an event");
});

await scenario("phone navigation menu, single-close inspector and no sideways scroll", async (page) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const s = await start(),
    id = s.incident_ids[0];
  await page.goto(UI + "/#/incidents");
  await button(page, "Navigation").click();
  await page.getByRole("dialog", { name: "Navigation" }).getByRole("link", { name: "Audit trail" }).click();
  await page.getByRole("heading", { name: "Audit trail" }).waitFor();
  assert.equal(await page.getByRole("dialog", { name: "Navigation" }).count(), 0);
  for (const k of ["investigation", "evidence", "response", "timeline", "audit"]) {
    await page.goto(route(id, k));
    await state(page, "malicious");
    assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      k + " scrolls sideways",
    );
  }
  await page.goto(route(id, "evidence"));
  await page.locator(".vertical .chip").first().click();
  const dialog = page.getByRole("dialog", { name: "Evidence" });
  await dialog.getByText("Original log line").waitFor();
  await capture(page, "inspector-390");
  assert.equal(await dialog.getByRole("button", { name: /close|dismiss/i }).count(), 1);
  await button(page, "Next citation").click();
  await dialog.getByText(/Citation 2 \//).waitFor();
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "detached" });
});

await scenario("the response column keeps every action for an entity, newest first", async (page) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const s = await start(),
    id = s.incident_ids[0];
  await page.goto(route(id, "response"));
  await action(page, C2).getByText("Reject").click();
  await confirm(page, "Confirm rejection");
  await action(page, C2)
    .getByText(/rejected/)
    .waitFor();
  await button(page, "+ Propose an action").click();
  await page.getByPlaceholder("IP address or account").fill(C2);
  await confirm(page, "Propose");
  await tab(page, "investigation");
  // The dialog closes before the reconciling reload lands (Response.tsx: choose(null), then
  // command.settle()), so wait for the lane to show the new proposal instead of reading the
  // label straight after the dialog hides.
  const lane = page.getByRole("button", {
    name: new RegExp("Review response for " + C2.replaceAll(".", "\\.") + ": block_ip proposed"),
  });
  await lane.waitFor();
  assert.match(await lane.getAttribute("aria-label"), /: block_ip proposed, block_ip rejected$/);
  assert.equal(await lane.locator("span:has(code)").count(), 2);
});

await scenario(
  "a resolved investigation reads as complete and the landing example as prerecorded",
  async (page) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(UI);
    const label = page.locator(".record header .recorded");
    assert.match(await label.innerText(), /prerecorded simulation · not live/i);
    assert.ok(await label.evaluate((e) => e.getBoundingClientRect().bottom <= innerHeight));
    const s = await start(),
      id = s.incident_ids[0];
    const approve = async (target) => {
      const { body } = await otherClient("/api/incidents/" + id);
      const a = body.actions.find((x) => x.target === target && x.status === "proposed");
      await otherClient("/api/actions/" + a.action_id + "/approve", {
        approver: "Reviewer",
        reason: "test",
        generation_id: s.generation_id,
      });
      await otherClient("/api/incidents/" + id + "/verify", { generation_id: s.generation_id });
    };
    await approve("185.220.101.45");
    await approve(C2);
    await page.goto(route(id));
    await state(page, "malicious");
    await page
      .locator(".life .final")
      .getByText(/resolved/i)
      .waitFor();
    assert.equal(await page.locator(".life .active").count(), 0);
    assert.match(await page.locator(".prompt").innerText(), /^Resolved\./);
  },
);
// Review of f48bb10, H1: a command that completes after the user has moved to a newer simulation
// must not reload, warn or supersede anything in the view the user is now looking at.
const SOURCE = "185.220.101.45";
const decide = async (s, target, verb = "approve") => {
  const { body } = await otherClient("/api/incidents/" + s.incident_ids[0]);
  const a = body.actions.find((x) => x.target === target && x.status === "proposed");
  return otherClient("/api/actions/" + a.action_id + "/" + verb, {
    approver: "Other analyst",
    reason: "independent client",
    generation_id: s.generation_id,
  });
};
const hold = () => {
  let release, reached;
  const gate = new Promise((r) => (release = r)),
    sent = new Promise((r) => (reached = r));
  return { gate, sent, release, reached };
};
const settled = async (page) => {
  await page.waitForTimeout(800);
  assert.equal(await page.getByText("This simulation was replaced").count(), 0, "misleading stale warning");
  await state(page, "benign");
  assert.match(await page.locator(".sim-info").innerText(), /admin_typo_lookalike · seed 7/);
};

await scenario(
  "a delayed verification for a replaced simulation leaves the newer view alone",
  async (page) => {
    const s = await start();
    await decide(s, SOURCE);
    await page.goto(route(s.incident_ids[0], "response"));
    const h = hold();
    await page.route(
      "**/api/incidents/*/verify",
      async (r) => {
        const response = await r.fetch(); // the backend completes the verification
        h.reached();
        await h.gate;
        await r.fulfill({ response });
      },
      { times: 1 },
    );
    await page.getByRole("button", { name: /Verify containment/ }).click();
    await h.sent;
    await runInUi(page, "Admin mistypes", 7);
    await state(page, "benign");
    h.release();
    await settled(page);
  },
);

for (const [when, forward] of [
  ["succeeds", true],
  ["is refused", false],
]) {
  await scenario(
    `an approval that ${when} after the simulation was replaced leaves the newer view alone`,
    async (page) => {
      const s = await start();
      await page.goto(route(s.incident_ids[0], "response"));
      const h = hold();
      await page.route(
        "**/api/actions/*/approve",
        async (r) => {
          if (forward) {
            const response = await r.fetch(); // approved in the old generation
            h.reached();
            await h.gate;
            await r.fulfill({ response });
          } else {
            h.reached();
            await h.gate;
            await r.continue(); // reaches the backend after the replacement: 409
          }
        },
        { times: 1 },
      );
      await action(page, C2).getByText("Approve & run").click();
      await page.getByPlaceholder("your name").fill("Reviewer");
      await page.locator("dialog .primary").click();
      await h.sent;
      await page.keyboard.press("Escape");
      await page.locator("dialog").waitFor({ state: "hidden" });
      await runInUi(page, "Admin mistypes", 7);
      await state(page, "benign");
      h.release();
      await settled(page);
    },
  );
}

// Review of f48bb10, H2: reads within one generation must describe one investigation state.
await scenario(
  "a mutation by another client between reads is never published as a mixed snapshot",
  async (page) => {
    const s = await start(),
      id = s.incident_ids[0];
    let mutated;
    const done = new Promise((r) => (mutated = r));
    await page.route(
      "**/api/incidents/" + id,
      async (r) => {
        const response = await r.fetch(); // detail before the approval
        await decide(s, SOURCE); // another analyst approves between the frontend's reads
        mutated();
        await r.fulfill({ response });
      },
      { times: 1 },
    );
    await page.route(
      "**/api/incidents/" + id + "/graph",
      async (r) => {
        await done; // graph after the approval
        await r.continue();
      },
      { times: 1 },
    );
    await page.goto(route(id, "response"));
    await action(page, SOURCE)
      .getByText(/executed/)
      .waitFor();
    assert.equal(await page.locator('.life [aria-current="step"]').innerText(), "Executing");
    await tab(page, "investigation");
    const lane = page.getByRole("button", {
      name: new RegExp("Review response for " + SOURCE.replaceAll(".", "\\.")),
    });
    assert.match(await lane.getAttribute("aria-label"), /block_ip executed$/);
  },
);

await scenario(
  "reads that never settle end in a bounded retry and a refresh-required state",
  async (page) => {
    const s = await start(),
      id = s.incident_ids[0];
    let reads = 0;
    const churn = async (r) => {
      reads++;
      await otherClient("/api/incidents/" + id + "/actions", {
        generation_id: s.generation_id,
        action_type: "block_ip",
        target: "203.0.113." + reads,
        analyst: "Other analyst",
        rationale: "independent client",
      });
      await r.continue();
    };
    await page.route("**/api/incidents/" + id + "/graph", churn);
    await page.goto(route(id));
    await page.getByText("The investigation changed while loading").waitFor();
    assert.equal(reads, 3, "bounded attempts, got " + reads);
    await page.unroute("**/api/incidents/" + id + "/graph", churn);
    await button(page, "Try again").click();
    await state(page, "malicious");
    const detail = (await otherClient("/api/incidents/" + id)).body;
    await tab(page, "response");
    await page
      .locator(".action")
      .nth(detail.actions.length - 1)
      .waitFor();
    assert.equal(await page.locator(".action").count(), detail.actions.length);
  },
);

await scenario("a graph whose actions disagree with the detail is never published", async (page) => {
  const s = await start(),
    id = s.incident_ids[0];
  let reads = 0;
  // The audit does not move, so only the detail/graph cross-check can catch this.
  const disagree = async (r) => {
    reads++;
    const response = await r.fetch();
    const graph = await response.json();
    const node = graph.nodes.find((n) => n.kind === "action");
    node.properties.status = "executed";
    await r.fulfill({ response, json: graph });
  };
  await page.route("**/api/incidents/" + id + "/graph", disagree);
  await page.goto(route(id));
  await page.getByText("The investigation changed while loading").waitFor();
  assert.equal(reads, 3, "bounded attempts, got " + reads);
  await page.unroute("**/api/incidents/" + id + "/graph", disagree);
  await button(page, "Try again").click();
  await state(page, "malicious");
});

// React Flow mounts nodes before measuring them and keeps them hidden until then, so a node can
// exist before it can take focus. Wait for it to be visible, focus it, and require that it owns
// document focus before the key is pressed: a key sent earlier goes to whatever had focus.
async function pressOnNode(node, key) {
  await node.waitFor({ state: "visible" });
  await node.focus();
  assert.ok(
    await node.evaluate((el) => el === document.activeElement),
    "the graph node must own document focus before " + key,
  );
  await node.page().keyboard.press(key);
}

// Review of f48bb10, M1: keyboard activation of graph nodes uses the pointer handlers.
await scenario("keyboard activation of network nodes inspects evidence like a click", async (page) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const s = await start(),
    id = s.incident_ids[0];
  const detail = (await otherClient("/api/incidents/" + id)).body;
  await page.goto(route(id));
  await button(page, "Network").click();
  await pressOnNode(page.locator(".react-flow__node.kind-event").first(), "Enter");
  const inspector = page.locator(".inspector");
  await inspector.getByText("Original log line").waitFor();
  const log = await inspector.locator("pre").innerText();
  assert.ok(detail.events.some((e) => e.metadata.original === log));
  await page.keyboard.press("Escape");
  await inspector.waitFor({ state: "hidden" });
  const det = detail.detections.at(-1);
  await pressOnNode(
    page.locator(".react-flow__node.kind-detection").filter({ hasText: det.title.slice(0, 20) }),
    " ",
  );
  await page.locator(".graph-detail").getByText(det.title).waitFor();
});
// Review of deaa784, H1-R: a command completion must never supersede a newer workspace request,
// including a refresh already in flight, and must still reconcile its own current view.
const flush = (page) => page.evaluate(() => new Promise((r) => setTimeout(r, 100)));
const notReplaced = async (page) => {
  await page.waitForTimeout(800);
  assert.equal(await page.getByText("This simulation was replaced").count(), 0, "misleading stale warning");
};

await scenario(
  "a verification completing during a refresh after replacement does not supersede it",
  async (page) => {
    const s = await start(),
      id = s.incident_ids[0];
    await decide(s, SOURCE);
    await page.goto(route(id, "response"));
    const verify = hold();
    await page.route(
      "**/api/incidents/*/verify",
      async (r) => {
        const response = await r.fetch();
        verify.reached();
        await verify.gate;
        await r.fulfill({ response }).catch(() => {});
      },
      { times: 1 },
    );
    await page.getByRole("button", { name: /Verify containment/ }).click();
    await verify.sent;
    const next = await start(); // same scenario and seed: same incident ID, new generation
    assert.equal(next.incident_ids[0], id);
    const graph = hold();
    await page.route(
      "**/api/incidents/" + id + "/graph",
      async (r) => {
        graph.reached();
        await graph.gate;
        await r.continue().catch(() => {}); // the scenario may have ended
      },
      { times: 1 },
    );
    await button(page, "Refresh").click();
    await graph.sent;
    const delivered = page.waitForResponse("**/api/incidents/*/verify");
    verify.release();
    await delivered;
    await flush(page);
    graph.release();
    await action(page, SOURCE)
      .getByText(/proposed/)
      .waitFor();
    await notReplaced(page);
    assert.equal(await page.locator(".result").count(), 0, "the new generation has no verification");
  },
);

await scenario(
  "an approval refused during a refresh after replacement does not supersede it",
  async (page) => {
    const s = await start(),
      id = s.incident_ids[0];
    await page.goto(route(id, "response"));
    const approve = hold();
    await page.route(
      "**/api/actions/*/approve",
      async (r) => {
        approve.reached();
        await approve.gate;
        await r.continue().catch(() => {}); // the scenario may have ended // reaches the backend after the replacement: 409
      },
      { times: 1 },
    );
    await action(page, C2).getByText("Approve & run").click();
    await page.getByPlaceholder("your name").fill("Reviewer");
    await page.locator("dialog .primary").click();
    await approve.sent;
    await page.keyboard.press("Escape");
    await start();
    const graph = hold();
    await page.route(
      "**/api/incidents/" + id + "/graph",
      async (r) => {
        graph.reached();
        await graph.gate;
        await r.continue().catch(() => {}); // the scenario may have ended
      },
      { times: 1 },
    );
    await button(page, "Refresh").click();
    await graph.sent;
    const refused = page.waitForResponse("**/api/actions/*/approve");
    approve.release();
    assert.equal((await refused).status(), 409);
    await flush(page);
    graph.release();
    await action(page, C2)
      .getByText(/proposed/)
      .waitFor();
    await notReplaced(page);
  },
);

await scenario(
  "a current-generation command completing during a refresh is reconciled after it",
  async (page) => {
    const s = await start(),
      id = s.incident_ids[0];
    await page.goto(route(id, "response"));
    await action(page, C2).getByText("Approve & run").waitFor();
    const approve = hold(),
      forward = hold();
    await page.route(
      "**/api/actions/*/approve",
      async (r) => {
        approve.reached();
        await forward.gate; // sent to the backend only once the refresh has read its last watermark
        const response = await r.fetch();
        forward.reached();
        await approve.gate;
        await r.fulfill({ response }).catch(() => {});
      },
      { times: 1 },
    );
    await action(page, C2).getByText("Approve & run").click();
    await page.getByPlaceholder("your name").fill("Reviewer");
    await page.locator("dialog .primary").click();
    await approve.sent;
    await page.keyboard.press("Escape");
    let audits = 0;
    const late = async (r) => {
      // The refresh's second audit read: the approval lands after it, then completes in the browser.
      if (++audits !== 2) return r.continue().catch(() => {});
      const response = await r.fetch();
      forward.release();
      await forward.sent;
      const delivered = page.waitForResponse("**/api/actions/*/approve");
      approve.release();
      await delivered;
      await flush(page);
      await r.fulfill({ response }).catch(() => {});
    };
    await page.route("**/api/audit", late);
    await button(page, "Refresh").click();
    await action(page, C2)
      .getByText(/executed/)
      .waitFor();
    await page.unroute("**/api/audit", late);
    await notReplaced(page);
    assert.equal(await page.locator('.life [aria-current="step"]').innerText(), "Executing");
  },
);

await scenario(
  "a command completing after the user left and returned to the incident is reconciled",
  async (page) => {
    const s = await start(),
      id = s.incident_ids[0];
    await page.goto(route(id, "response"));
    const approve = hold();
    await page.route(
      "**/api/actions/*/approve",
      async (r) => {
        approve.reached();
        await approve.gate; // still unsent while the user navigates away and back
        await r.continue().catch(() => {}); // the scenario may have ended
      },
      { times: 1 },
    );
    await action(page, C2).getByText("Approve & run").click();
    await page.getByPlaceholder("your name").fill("Reviewer");
    await page.locator("dialog .primary").click();
    await approve.sent;
    await page.keyboard.press("Escape");
    await page.getByRole("link", { name: "Incidents", exact: true }).click();
    await page.getByRole("link", { name: /Open investigation/ }).click(); // in-app, same document
    await state(page, "malicious");
    await tab(page, "response");
    await action(page, C2)
      .getByText(/proposed/)
      .waitFor();
    assert.equal(await page.evaluate(() => history.length > 1), true);
    const done = page.waitForResponse("**/api/actions/*/approve");
    approve.release();
    assert.equal((await done).status(), 200);
    await action(page, C2)
      .getByText(/executed/)
      .waitFor();
    await notReplaced(page);
  },
);

// Review of deaa784, H2-R: simulation metadata belongs inside the change watermark.
await scenario(
  "a verification between the simulation read and the first watermark keeps the clock coherent",
  async (page) => {
    const s = await start(),
      id = s.incident_ids[0];
    await decide(s, SOURCE);
    const first = async (r) => {
      // The first audit read of the load: verify from another client just before it.
      await otherClient("/api/incidents/" + id + "/verify", { generation_id: s.generation_id });
      await r.continue().catch(() => {}); // the scenario may have ended
    };
    await page.route("**/api/audit", first, { times: 1 });
    await page.goto(route(id, "response"));
    await page.getByText(/Verification failed, incident reopened/).waitFor();
    const now = (await otherClient("/api/simulations/current")).body.now;
    assert.match(
      await page.locator(".sim-info").innerText(),
      new RegExp("sim. clock " + now.slice(11, 19) + "Z"),
    );
  },
);
// Review of d862281, H1-R2: reconciliation ownership outlives the landing page.
await scenario(
  "an approval completing after Argos home, Launch workspace and the same investigation is reconciled",
  async (page) => {
    const s = await start(),
      id = s.incident_ids[0];
    await page.goto(route(id, "response"));
    const approve = hold();
    await page.route(
      "**/api/actions/*/approve",
      async (r) => {
        approve.reached();
        await approve.gate; // unsent while the user visits the landing page and comes back
        await r.continue().catch(() => {}); // the scenario may have ended
      },
      { times: 1 },
    );
    await action(page, C2).getByText("Approve & run").click();
    await page.getByPlaceholder("your name").fill("Reviewer");
    await page.locator("dialog .primary").click();
    await approve.sent;
    await page.keyboard.press("Escape");
    await page.getByRole("link", { name: "Argos home" }).click();
    await page
      .getByRole("link", { name: /Launch workspace/ })
      .first()
      .click();
    await page.getByRole("link", { name: /Open investigation/ }).click();
    await state(page, "malicious");
    await tab(page, "response");
    await action(page, C2)
      .getByText(/proposed/)
      .waitFor();
    assert.equal(await page.evaluate(() => history.length > 3), true, "one document throughout");
    const done = page.waitForResponse("**/api/actions/*/approve");
    approve.release();
    assert.equal((await done).status(), 200);
    await action(page, C2)
      .getByText(/executed/)
      .waitFor();
    await notReplaced(page);
  },
);
// ---------------------------------------------------------------- live updates (Phase 3)
// The workspace listens to GET /api/live (Server-Sent Events) and reloads through the normal
// coherent-snapshot path when the investigation changes; these scenarios never press Refresh.
const live = (page, label) => page.locator(".bar .live").filter({ hasText: label }).waitFor();
const decideAs = async (s, target) => {
  const { body } = await otherClient("/api/incidents/" + s.incident_ids[0]);
  const a = body.actions.find((x) => x.target === target && x.status === "proposed");
  return otherClient("/api/actions/" + a.action_id + "/approve", {
    approver: "Other analyst",
    reason: "independent client",
    generation_id: s.generation_id,
  });
};

await scenario("another client's approval appears live, without a refresh", async (page) => {
  const s = await start();
  await page.goto(route(s.incident_ids[0], "response"));
  await action(page, C2).getByText(/proposed/).waitFor();
  await live(page, "Live");
  assert.equal((await decideAs(s, C2)).status, 200);
  await action(page, C2).getByText(/executed/).waitFor();
  assert.equal(await page.getByText("This simulation was replaced").count(), 0);
});

await scenario("a simulation started elsewhere replaces the incident list live", async (page) => {
  await start();
  await page.goto(UI + "/#/incidents");
  await page.locator("button.summary").getByText(/malicious/).waitFor();
  await live(page, "Live");
  await start({ scenario_id: "background_only", seed: 3 });
  await page.getByText("No incidents in this run").waitFor();
  assert.match(await page.locator(".sim-info").innerText(), /seed 3/);
});

await scenario("after the live stream fails, reconnecting reconciles what was missed", async (page) => {
  const s = await start();
  let refuse = true;
  // The stream is refused (as while the API or a service behind it is unavailable) until the
  // other analyst has acted; the UI must then reconnect and catch up by itself.
  await page.route("**/api/live*", (r) =>
    refuse
      ? r.fulfill({ status: 503, contentType: "text/event-stream", body: "", headers: { "access-control-allow-origin": "*" } })
      : r.fallback(),
  );
  await page.goto(route(s.incident_ids[0], "response"));
  await action(page, C2).getByText(/proposed/).waitFor();
  await page.locator('.bar .live[data-state="reconnecting"], .bar .live[data-state="offline"]').waitFor();
  assert.equal((await decideAs(s, C2)).status, 200);
  await page.waitForTimeout(300);
  assert.equal(await action(page, C2).getByText(/executed/).count(), 0, "no update while disconnected");
  refuse = false;
  // Reconnect backoff with jitter: at most 8 s after four refusals.
  await page.locator(".bar .live").filter({ hasText: "Live" }).waitFor({ timeout: 20000 });
  await action(page, C2).getByText(/executed/).waitFor({ timeout: 20000 });
});

await scenario("a 503 from the API shows the service-unavailable state, then recovers", async (page) => {
  const s = await start();
  let unavailable = true;
  await page.route("**/api/incidents", (r) =>
    unavailable
      ? r.fulfill({ status: 503, json: { detail: "service temporarily unavailable" }, headers: { "access-control-allow-origin": "*" } })
      : r.fallback(),
  );
  await page.goto(UI + "/#/incidents");
  await page.getByText("Argos is temporarily unavailable").waitFor();
  unavailable = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await page.locator("button.summary").getByText(/malicious/).waitFor();
  assert.equal(s.incident_ids.length > 0, true);
});

await browser.close();
console.log(results.join("\n"));
if (results.some((r) => r.startsWith("FAIL"))) process.exit(1);
