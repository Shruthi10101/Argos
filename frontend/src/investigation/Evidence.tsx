import { useState } from "react";
import { ChevronDown, ChevronRight, Check, Minus, Maximize2, Minimize2, X } from "lucide-react";
import { shortId } from "../api/client";
import { clock } from "./format";
import { Pager, type Detail, type Graph, type Inspect } from "./shared";
import { eventTitle, endpoints } from "./ledgerModel";
export function Chips({ ids, inspect }: { ids: string[]; inspect: Inspect }) {
  return ids.length ? (
    <button
      className="chip"
      aria-label={"Inspect " + shortId(ids[0]) + " · " + ids.length + " events"}
      onClick={() => inspect(ids)}
    >
      {shortId(ids[0])}
      {ids.length > 1 && <span>+{ids.length - 1}</span>}
    </button>
  ) : null;
}
export function Hypotheses({ d, focus, inspect }: { d: Detail; focus?: string; inspect: Inspect }) {
  const [open, set] = useState<string[]>([d.hypotheses[0]?.hypothesis_id]);
  return (
    <aside className="hyp">
      <small>Competing hypotheses</small>
      {d.hypotheses.map((h) => {
        const id = h.hypothesis_id,
          expanded = open.includes(id);
        return (
          <section key={id}>
            <button
              className="hyphead"
              aria-expanded={expanded}
              onClick={() => set(expanded ? open.filter((i) => i !== id) : [...open, id])}
            >
              <div className="rating">
                <strong>{h.title}</strong>
                <b>{h.score.toFixed(2)}</b>
                <div>
                  <i
                    style={{
                      width: h.score * 100 + "%",
                      background: h.kind === "malicious" ? "var(--red)" : "var(--dim)",
                    }}
                  />
                </div>
              </div>
              <span className="row">
                {h.kind} · {h.predicates.filter((p) => p.passed).length} of {h.predicates.length} checks
                passed {expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
              </span>
            </button>
            {expanded &&
              h.predicates.map((p) => (
                <div
                  key={p.predicate_id}
                  className={"check " + (focus && p.event_ids.includes(focus) ? "highlight" : "")}
                >
                  {p.passed ? (
                    <Check aria-label="Passed" className="good" size={15} />
                  ) : (
                    <Minus aria-label="Unmet" size={15} />
                  )}
                  <details>
                    <summary>{p.description}</summary>
                    <p>
                      {p.detail} · Weight {p.weight}
                    </p>
                  </details>
                  <Chips ids={p.event_ids} inspect={inspect} />
                </div>
              ))}
          </section>
        );
      })}
      <p>Score is the weighted share of checks passed. Rule-derived, not a probability.</p>
    </aside>
  );
}
export function Inspector({
  d,
  g,
  ids,
  close,
  select,
  wide,
  expand,
}: {
  d: Detail;
  g: Graph;
  ids: string[];
  close: () => void;
  select: (n: number) => void;
  wide: boolean;
  expand: () => void;
}) {
  const [tab, set] = useState("Details");
  const id = ids[0],
    e = d.events.find((x) => x.event_id === id);
  if (!e) return null;
  const edges = g.edges.filter((x) => x.target === id || x.source === id);
  const position = d.events.indexOf(e);
  const related = edges.map((x) => [
    x.kind,
    g.nodes.find((n) => n.node_id === (x.source === id ? x.target : x.source))?.label,
  ]);
  return (
    <aside
      className={"inspector " + (wide ? "wide" : "")}
      aria-label="Evidence inspector"
      onKeyDown={(ev) => {
        if (ev.key === "Escape") close();
      }}
    >
      <div className="row">
        <small>Evidence inspector</small>
        <span className="spacer" />
        <button aria-label={wide ? "Shrink inspector" : "Expand inspector"} onClick={expand}>
          {wide ? <Minimize2 size={16} /> : <Maximize2 size={16} />}
        </button>
        <button autoFocus aria-label="Close inspector" onClick={close}>
          <X size={18} />
        </button>
      </div>
      <h2>{eventTitle(e)}</h2>
      <code>
        event {shortId(id)} · {clock(e.time)}Z simulated
      </code>
      <div className="tools">
        <button disabled={!position} onClick={() => select(position - 1)}>
          ← Previous
        </button>
        <span>
          {position + 1} / {d.events.length}
        </span>
        <button disabled={position === d.events.length - 1} onClick={() => select(position + 1)}>
          Next →
        </button>
      </div>
      <div className="segment">
        {["Details", "Relationships", "Raw JSON"].map((k) => (
          <button key={k} aria-pressed={tab === k} onClick={() => set(k)}>
            {k}
            {k === "Relationships" ? " " + edges.length : ""}
          </button>
        ))}
      </div>
      {tab === "Raw JSON" ? (
        <pre>{JSON.stringify(e, null, 2)}</pre>
      ) : tab === "Relationships" ? (
        <>
          {!edges.length && <p>No direct graph edges for this event.</p>}
          {related.map(([k, v], i) => (
            <div className="line" key={i}>
              <small>{k}</small>
              {v}
            </div>
          ))}
        </>
      ) : (
        <>
          <dl>
            {Object.entries({
              User: e.actor.user,
              Source: e.src_endpoint?.ip,
              Device: e.device?.hostname,
              Target: [e.dst_endpoint?.hostname, e.dst_endpoint?.ip, e.dst_endpoint?.port]
                .filter(Boolean)
                .join(" · "),
              "Source type": e.metadata.source_type,
              Position: e.metadata.position,
            }).map(([k, v]) =>
              v ? (
                <div key={k}>
                  <dt>{k}</dt>
                  <dd>{v}</dd>
                </div>
              ) : null,
            )}
          </dl>
          <small>Original log line</small>
          <pre>{e.metadata.original ?? "No original line recorded"}</pre>
          <p>Simulator output · untrusted text shown verbatim.</p>
          <small>Cited by</small>
          {d.detections
            .filter((x) => x.event_ids.includes(id))
            .map((x) => (
              <div className="line" key={x.detection_id}>
                Detection · {x.title} <code>{x.score.toFixed(2)}</code>
              </div>
            ))}
          {d.hypotheses.map((h) => {
            const ps = h.predicates.filter((p) => p.event_ids.includes(id));
            return ps.length ? (
              <details key={h.hypothesis_id} className="line">
                <summary>
                  {ps.length} {ps.length === 1 ? "check" : "checks"} in “{h.title}”
                </summary>
                {ps.map((p) => (
                  <p key={p.predicate_id}>
                    {p.passed ? "✓" : "–"} {p.detail}
                  </p>
                ))}
              </details>
            ) : null;
          })}
          {d.actions
            .filter((a) => a.evidence_event_ids.includes(id))
            .map((a) => (
              <div className="line" key={a.action_id}>
                Action · {a.action_type} {a.target} · {a.status}
              </div>
            ))}
          {d.verifications
            .flatMap((v) => [...v.checks, ...v.action_outcomes])
            .filter((x) => x.event_ids.includes(id))
            .map((x, i) => (
              <div key={i} className="line">
                Verification · {x.detail}
              </div>
            ))}
        </>
      )}
    </aside>
  );
}
export function EvidenceList({ d, inspect, focus }: { d: Detail; inspect: Inspect; focus?: string }) {
  const [q, search] = useState(""),
    [page, set] = useState(0);
  const rows = d.events.filter((e) =>
    (e.event_id + " " + e.metadata.original + " " + eventTitle(e)).toLowerCase().includes(q.toLowerCase()),
  );
  return (
    <div className="list">
      <div className="row">
        <input
          aria-label="Search events"
          placeholder="Event ID or log text"
          value={q}
          onChange={(e) => {
            search(e.target.value);
            set(0);
          }}
        />
        {rows.length} events
        <Pager page={page} count={Math.ceil(rows.length / 40)} set={set} />
      </div>
      {rows.slice(page * 40, page * 40 + 40).map((e) => (
        <button
          className="eventrow"
          key={e.event_id}
          aria-pressed={focus === e.event_id}
          onClick={() => inspect([e.event_id])}
        >
          <time>{clock(e.time)}</time>
          <span>
            {eventTitle(e)}
            <br />
            <code>{endpoints(e)}</code>
          </span>
          <code>{shortId(e.event_id)}</code>
        </button>
      ))}
    </div>
  );
}
