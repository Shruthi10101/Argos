import { useState } from "react";
import { Chips } from "./Evidence";
import { eventTitle, groupEvents, endpoints } from "./ledgerModel";
import { clock } from "./format";
import { Pager, type Detail, type Inspect } from "./shared";
export function Timeline({ d, inspect }: { d: Detail; inspect: Inspect }) {
  const [filter, choose] = useState("Everything"),
    [page, set] = useState(0);
  const entries = [
    ...groupEvents(d.events, true, d.detections).map((xs) => ({
      kind: "Events",
      time: xs[0].time,
      title: (xs.length > 1 ? xs.length + " × " : "") + eventTitle(xs[0]),
      text:
        xs.length === 1
          ? (xs[0].metadata.original ?? endpoints(xs[0]))
          : endpoints(xs[0]) + " · through " + clock(xs.at(-1)!.time),
      ids: xs.map((x) => x.event_id),
    })),
    ...d.detections.map((x) => ({
      kind: "Detections",
      time: x.time,
      title: x.title,
      text: "Detector score " + x.score.toFixed(2),
      ids: x.event_ids,
    })),
    // A decision made immediately after verification shares its window end timestamp.
    ...d.verifications.map((v) => ({
      kind: "Verification",
      time: v.window_end,
      title: v.passed ? "Containment verified" : "Verification failed · reopened",
      text: v.checks
        .filter((x) => !x.passed)
        .map((x) => x.detail)
        .join(" "),
      ids: [...new Set(v.checks.flatMap((x) => x.event_ids))],
    })),
    ...d.audit
      .filter((x) => x.operation.startsWith("action."))
      .map((x) => ({
        kind: "Decisions",
        time: x.time,
        title: (x.after ?? x.operation) + " · " + x.actor,
        milestone: x.after === "approved" || x.after === "rejected",
        text: x.detail,
        ids: d.actions.find((a) => a.action_id === x.subject_id)?.evidence_event_ids ?? [],
      })),
  ].sort((a, b) => a.time.localeCompare(b.time));
  const rows = entries.filter((x) => filter === "Everything" || filter === x.kind);
  return (
    <div className="page timeline">
      <div>
        <div className="tools filters">
          {["Everything", "Events", "Detections", "Decisions", "Verification"].map((k) => (
            <button
              aria-pressed={k === filter}
              key={k}
              onClick={() => {
                choose(k);
                set(0);
              }}
            >
              {k}
            </button>
          ))}{" "}
          <span className="muted">Simulated time · UTC</span>
        </div>
        {!rows.length && <p>No records in this filter.</p>}
        {rows.slice(page * 40, page * 40 + 40).map((r, i) => (
          <div className="eventrow" key={i} tabIndex={-1} id={"moment-" + (page * 40 + i)}>
            <time>{clock(r.time)}</time>
            <div>
              <small>{r.kind}</small>
              {r.title}
              <br />
              <code className="muted">{r.text}</code>
            </div>
            <Chips ids={r.ids} inspect={inspect} />
          </div>
        ))}
        <Pager page={page} count={Math.ceil(rows.length / 40)} set={set} />
      </div>
      <aside>
        <small>Jump to</small>
        {entries
          .map((x, i) => ({ x, i }))
          .filter(
            ({ x, i }) =>
              (x.kind === "Detections" && entries.findIndex((y) => y.kind === "Detections") === i) ||
              x.kind === "Verification" ||
              ("milestone" in x && x.milestone),
          )
          .map(({ x, i }) => (
            <button
              className="line"
              key={i}
              onClick={() => {
                choose("Everything");
                set(Math.floor(i / 40));
                requestAnimationFrame(() => document.getElementById("moment-" + i)?.focus());
              }}
            >
              <time>{clock(x.time)}</time> · {x.kind}
              <br />
              {x.title}
            </button>
          ))}
      </aside>
    </div>
  );
}
