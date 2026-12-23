// Unit checks for target-guard.mjs (no servers needed): node e2e/target-guard.test.mjs
import assert from "node:assert/strict";
import { refuseDevPorts, refuseMismatchedBundle } from "./target-guard.mjs";

const local = {};
assert.throws(() => refuseDevPorts("http://127.0.0.1:8000", "http://127.0.0.1:4173", local), /8000/);
assert.throws(() => refuseDevPorts("http://127.0.0.1:8010", "http://localhost:5173", local), /5173/);
refuseDevPorts("http://127.0.0.1:8010", "http://127.0.0.1:4173", local);
refuseDevPorts("http://127.0.0.1:8000", "http://127.0.0.1:4173", { CI: "true" });
refuseDevPorts("http://127.0.0.1:8000", "http://127.0.0.1:4173", { ARGOS_E2E_ALLOW_DEV_PORTS: "1" });

const site = (api) => async (url) => ({
  text: async () =>
    url.endsWith("/") ? '<script type="module" src="/assets/index-x.js"></script>' : `const A="${api}";`,
});
await refuseMismatchedBundle("http://127.0.0.1:8010", "http://127.0.0.1:4173", site("http://127.0.0.1:8010"));
await assert.rejects(
  refuseMismatchedBundle("http://127.0.0.1:8010", "http://127.0.0.1:4173", site("http://127.0.0.1:8000")),
  /not built for the API under test/,
);
console.log("target-guard: ok");
