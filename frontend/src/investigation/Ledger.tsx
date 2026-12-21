import { useMemo, useState, useEffect, useRef } from "react";
import { Globe, Server, User } from "lucide-react";
import { groupEvents, ledgerModel, eventTitle, endpoints } from "./ledgerModel";
import { Chips } from "./Evidence";
import { clock } from "./format";
import { Pager, State, type Detail, type Graph, type Inspect } from "./shared";
const LIMIT = 36;
export function Ledger({
  d,
  g,
  focus,
  inspect,
  mobile,
  respond,
}: {
  d: Detail;
  g: Graph;
  focus?: string;
  inspect: Inspect;
  mobile: boolean;
  respond: () => void;
}) {
  const { events, rows, links } = useMemo(() => ledgerModel(d, g), [d, g]);
  const [compact, group] = useState(events.length > LIMIT || mobile),
    [page, set] = useState(0);
  const groups = useMemo(
    () => groupEvents(events, compact || mobile, d.detections),
    [events, compact, mobile, d.detections],
  );
  const scroll = useRef<HTMLDivElement>(null);
  const currentPage = Math.min(page, Math.max(0, Math.ceil(groups.length / LIMIT) - 1));
  const shown = groups.slice(currentPage * LIMIT, currentPage * LIMIT + LIMIT);
  useEffect(() => {
    scroll.current?.scrollTo({ left: 0, top: 0 });
  }, [currentPage]);
  useEffect(() => {
    if (!focus) return;
    const pos = groups.findIndex((xs) => xs.some((e) => e.event_id === focus));
    if (pos >= 0) set(Math.floor(pos / LIMIT));
  }, [focus, groups]);
  useEffect(() => {
    scroll.current?.querySelector(".marking.current")?.scrollIntoView({ block: "nearest", inline: "center" });
  }, [page, focus]);
  // Preserve chronology. Give long gaps more space, without crushing dense login bursts.
  const points = [0];
  for (let i = 1; i < shown.length; i++) {
    const gap = Date.parse(shown[i][0].time) - Date.parse(shown[i - 1].at(-1)!.time);
    points.push(points[i - 1] + Math.max(1, Math.min(5, Math.sqrt(gap / 1000) / 3)));
  }
  const x = (i: number) => (100 * (points[i] + 0.55)) / (points.at(-1)! + 1.1);
  const keys = new Set(shown.flatMap((xs) => [...(links.get(xs[0].event_id) ?? [])]));
  const visible = rows.filter((r) => keys.has(r.node.node_id));
  const ticks: number[] = [];
  for (let k = 0; k < shown.length; k++)
    if (!ticks.length || points[k] - points[ticks.at(-1)!] >= 5) ticks.push(k);
  const other = d.events.length - events.length;
  return (
    <div className="ledger">
      {(events.length > LIMIT || other > 0) && (
        <div className="tools limits">
          {!mobile && events.length > LIMIT && (
            <button
              className="btn"
              onClick={() => {
                group(!compact);
                set(0);
              }}
            >
              {compact ? "Ungroup" : "Group repeats"}
            </button>
          )}
          <Pager page={currentPage} count={Math.ceil(groups.length / LIMIT)} set={set} />
          {other > 0 && <span>{other} citations without entity edges · see List</span>}
        </div>
      )}
      <div className="scroll" ref={scroll}>
        {mobile ? (
          <div className="list vertical">
            <small>Evidence ledger · time runs down · {events.length} events</small>
            {shown.map((xs) => (
              <div className="line" key={xs[0].event_id}>
                <b>
                  {xs.length > 1 ? xs.length + " × " : ""}
                  {eventTitle(xs[0])}
                </b>
                <p>{endpoints(xs[0])}</p>
                <time>
                  {clock(xs[0].time)} {xs.length > 1 && "– " + clock(xs.at(-1)!.time)}
                </time>{" "}
                <Chips ids={xs.map((e) => e.event_id)} inspect={inspect} />
              </div>
            ))}
            <small>Detections</small>
            {d.detections.map((det) => (
              <div key={det.detection_id} className="line">
                {det.title} · {det.score.toFixed(2)} <Chips ids={det.event_ids} inspect={inspect} />
              </div>
            ))}
          </div>
        ) : (
          <div className="matrix" style={{ minWidth: Math.max(610, (points.at(-1) ?? 0) * 10 + 310) }}>
            <small>Entities</small>
            <div className="ticks">
              {shown.map(([e], i) =>
                ticks.includes(i) ? (
                  <time key={e.event_id} style={{ left: x(i) + "%" }}>
                    {clock(e.time).slice(0, points[i] - points[i - 1] >= 4 ? 5 : 8)}
                  </time>
                ) : null,
              )}
            </div>
            <small>Response</small>
            <div>
              {visible.map(({ node, ids }) => {
                const Icon = node.kind === "user" ? User : node.kind === "host" ? Server : Globe;
                return (
                  <div className="lane" key={node.node_id}>
                    <Icon size={15} />
                    <button onClick={() => inspect([...ids])}>
                      <code>{node.label}</code>
                      <span>
                        {node.kind} · {ids.size} events
                      </span>
                    </button>
                  </div>
                );
              })}
            </div>
            <div className="tracks">
              {visible.map((r) => (
                <div className="track" key={r.node.node_id} />
              ))}
              {shown.map((xs, i) => {
                const e = xs[0],
                  ids = xs.map((e) => e.event_id),
                  linked = visible.flatMap((r, k) => (links.get(e.event_id)?.has(r.node.node_id) ? [k] : []));
                if (!linked.length) return null;
                const label =
                  clock(e.time) +
                  " · " +
                  eventTitle(e) +
                  " · " +
                  endpoints(e) +
                  (xs.length > 1 ? " · " + xs.length + " events" : "");
                return (
                  <button
                    key={e.event_id}
                    aria-label={label}
                    className={"marking " + e.status + (focus && ids.includes(focus) ? " current" : "")}
                    style={{
                      left: x(i) + "%",
                      top: "calc(var(--lane) * " + (linked[0] + 0.5) + ")",
                      height: "calc(var(--lane) * " + (linked.at(-1)! - linked[0]) + " + 12px)",
                    }}
                    onClick={() => inspect(ids)}
                  >
                    {linked.map((line) => (
                      <i key={line} style={{ top: "calc(var(--lane) * " + (line - linked[0]) + ")" }} />
                    ))}
                    {xs.length > 1 && <b>×{xs.length}</b>}
                    <span className="tip" role="tooltip">
                      {label}
                    </span>
                  </button>
                );
              })}
            </div>
            <div>
              {visible.map((r) => (
                <div className="lane targets" key={r.node.node_id}>
                  {r.actions.length > 0 && (
                    <button onClick={respond}>
                      <code>{r.actions.at(-1)!.action_type}</code>
                      <State value={r.actions.at(-1)!.status} />
                    </button>
                  )}
                </div>
              ))}
            </div>
            <small>Detections</small>
            <div className="brackets">
              {d.detections.map((det) => {
                const ids = new Set(det.event_ids);
                const hits = shown.flatMap((xs, i) => (xs.some((e) => ids.has(e.event_id)) ? [i] : []));
                if (!hits.length) return null;
                const start = x(hits[0]),
                  end = x(hits.at(-1)!);
                return (
                  <button
                    className={focus && ids.has(focus) ? "lit" : ""}
                    key={det.detection_id}
                    aria-label={det.title}
                    onClick={() => inspect(det.event_ids)}
                  >
                    <span style={{ left: Math.min(start, 38) + "%" }}>
                      ◇{" "}
                      {det.detector_id === "auth.failed_then_successful_login"
                        ? "Failed logins, then a success"
                        : det.detector_id === "net.first_seen_destination_after_login"
                          ? "First-seen destination after login"
                          : det.detector_id === "net.beacon_periodicity"
                            ? "Periodic beaconing · port " + det.attributes.destination_port
                            : det.title}{" "}
                      <code>{det.score.toFixed(2)}</code>
                    </span>
                    <i style={{ left: start + "%", width: end - start + "%" }} />
                    {hits.map((k) => (
                      <b key={k} style={{ left: x(k) + "%" }} />
                    ))}
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
      {!mobile && (
        <div className="legend">
          <span>□ Failed event</span>
          <span>■ Successful event</span>
          <span>◇ Detection · rule score</span>
          <span className="wait">○ Proposed</span>
          <span className="good">● Verified</span>
          <span>Time gaps compressed</span>
        </div>
      )}
    </div>
  );
}
