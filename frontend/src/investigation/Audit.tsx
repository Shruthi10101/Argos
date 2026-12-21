import { useState } from "react";
import { clock } from "./format";
import { Pager } from "./shared";
import type { Schemas } from "../api/client";
export function Audit({ records }: { records: Schemas["AuditRecord"][] }) {
  const [q, search] = useState(""),
    [people, actor] = useState("All actors"),
    [op, operation] = useState(""),
    [reverse, sort] = useState(true),
    [page, set] = useState(0);
  const matches = records.filter(
    (x) =>
      (!op || x.operation === op) &&
      (people === "All actors" || (people === "Argos") === /^argos(-|$)/i.test(x.actor)) &&
      Object.values(x).join(" ").toLowerCase().includes(q.toLowerCase()),
  );
  if (reverse) matches.reverse();
  const count = Math.ceil(matches.length / 50),
    index = Math.min(page, Math.max(0, count - 1));
  return (
    <section className="page audit">
      <div className="row">
        <div>
          <h1>Audit trail</h1>
          <p>State changes, proposals, decisions and verification in this simulation.</p>
        </div>
        <input
          aria-label="Search audit"
          placeholder="Search detail or subject ID"
          value={q}
          onChange={(e) => {
            search(e.target.value);
            set(0);
          }}
        />
      </div>
      <div className="row">
        <div className="tools filters">
          {["All actors", "People", "Argos"].map((k) => (
            <button
              key={k}
              aria-pressed={people === k}
              onClick={() => {
                actor(k);
                set(0);
              }}
            >
              {k}
            </button>
          ))}
          <select
            aria-label="Operation"
            value={op}
            onChange={(e) => {
              operation(e.target.value);
              set(0);
            }}
          >
            <option value="">All operations</option>
            {[...new Set(records.map((x) => x.operation))].map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
        </div>
        <button
          onClick={() => {
            sort(!reverse);
            set(0);
          }}
        >
          {reverse ? "Newest" : "Oldest"} first · {matches.length} records
        </button>
      </div>
      <div className="auditline grid-title">
        <span>#</span>
        <span>Time UTC</span>
        <span>Actor</span>
        <span>Operation</span>
        <span>State change</span>
        <span>Detail</span>
      </div>
      {matches.slice(index * 50, index * 50 + 50).map((x) => (
        <details key={x.sequence}>
          <summary className="auditline">
            <code>{x.sequence}</code>
            <time>{clock(x.time)}Z</time>
            <b>{x.actor}</b>
            <code>{x.operation}</code>
            <code>
              {x.before ?? "—"} → {x.after ?? "—"}
            </code>
            <span>{x.detail}</span>
          </summary>
          <pre>{JSON.stringify(x, null, 2)}</pre>
        </details>
      ))}
      <Pager page={index} set={set} count={count} />
    </section>
  );
}
