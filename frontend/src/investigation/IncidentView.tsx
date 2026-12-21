import { useState } from "react";
import { CheckCircle2, CircleSlash, ShieldCheck, XCircle } from "lucide-react";
import { api, ApiError, shortId, type Schemas } from "../api/client";
import { EvidenceGraph } from "./EvidenceGraph";

type Detail = Schemas["IncidentDetail"];

export function EventChips({ ids, onFocus }: { ids: string[]; onFocus: (id: string) => void }) {
  const shown = ids.slice(0, 8);
  return (
    <span className="chips">
      {shown.map((eventId) => (
        <button key={eventId} className="event-chip" title={eventId} onClick={() => onFocus(eventId)}>
          {shortId(eventId)}
        </button>
      ))}
      {ids.length > shown.length && <span className="muted"> +{ids.length - shown.length} more</span>}
    </span>
  );
}

function Hypotheses({ detail, onFocus }: { detail: Detail; onFocus: (id: string) => void }) {
  return (
    <div className="panel-block">
      <h3>Competing hypotheses</h3>
      <p className="hint">
        Rule-derived score: share of expected-evidence weight met. Not a probability, not AI.
      </p>
      {detail.hypotheses.map((h) => (
        <details key={h.hypothesis_id} className={`hypothesis ${h.kind}`} open={h.rank === 1}>
          <summary>
            <span className="rank">#{h.rank}</span>
            <span className="h-title">{h.title}</span>
            <span className={`pill ${h.kind}`}>{h.kind}</span>
            <span className="score-bar" title={`score ${h.score}`}>
              <i style={{ width: `${h.score * 100}%` }} />
            </span>
            <span className="h-score">{h.score.toFixed(2)}</span>
          </summary>
          <ul className="predicates">
            {h.predicates.map((p) => (
              <li key={p.predicate_id} className={p.passed ? "met" : "unmet"}>
                {p.passed ? <CheckCircle2 size={14} /> : <CircleSlash size={14} />}
                <div>
                  <strong>{p.description}</strong> <span className="muted">(weight {p.weight})</span>
                  <div className="detail">{p.detail}</div>
                  <EventChips ids={p.event_ids} onFocus={onFocus} />
                </div>
              </li>
            ))}
          </ul>
        </details>
      ))}
    </div>
  );
}

function Detections({ detail, onFocus }: { detail: Detail; onFocus: (id: string) => void }) {
  return (
    <div className="panel-block">
      <h3>Detections</h3>
      {detail.detections.map((d) => (
        <div key={d.detection_id} className="detection">
          <div>
            <strong>{d.title}</strong>{" "}
            <span className="muted">
              {d.detector_id} v{d.detector_version} · rule-derived score {d.score.toFixed(2)}
            </span>
          </div>
          <div className="detail">{d.description}</div>
          {d.techniques.length > 0 && (
            <div className="detail">
              Candidate ATT&CK (unconfirmed):{" "}
              {d.techniques.map((t) => `${t.technique_id} ${t.name}`).join(", ")}
            </div>
          )}
          <EventChips ids={d.event_ids} onFocus={onFocus} />
        </div>
      ))}
    </div>
  );
}

function Actions({
  detail,
  approver,
  onChanged,
  onFocus,
}: {
  detail: Detail;
  approver: string;
  onChanged: (message: string | null) => Promise<void>;
  onFocus: (id: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [draft, setDraft] = useState<{ type: Schemas["ActionType"]; target: string; rationale: string }>({
    type: "block_ip",
    target: "",
    rationale: "",
  });
  const incidentId = detail.incident.incident_id;
  const generation_id = detail.generation_id; // commands are refused if the run was replaced
  const state = detail.incident.investigation_state;
  const lastOutcome = new Map<string, Schemas["ActionVerification"]>();
  for (const v of detail.verifications) for (const o of v.action_outcomes) lastOutcome.set(o.action_id, o);
  const run = async (work: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await work();
      await onChanged(done);
    } catch (error) {
      await onChanged(error instanceof ApiError ? `Refused: ${error.message}` : "Request failed");
    } finally {
      setBusy(false);
    }
  };
  const canAct = ["assessed", "awaiting_approval", "executing"].includes(state);
  const executed = detail.actions.some((a) => a.status === "executed");

  return (
    <div className="panel-block">
      <h3>Response actions (simulated)</h3>
      <p className="hint">
        Nothing runs without a named approver. Actions change only the simulated environment.
      </p>
      {detail.actions.length === 0 && <p className="muted">No actions proposed.</p>}
      {detail.actions.map((a) => {
        const outcome = lastOutcome.get(a.action_id);
        return (
        <div key={a.action_id} className={`action ${a.status}`} data-testid={`action-${a.target}`}>
          <div className="action-head">
            <strong>
              {a.action_type.replace("_", " ")} {a.target}
            </strong>
            <span className={`pill status-${a.status}`}>
              {a.status === "executed" && outcome?.outcome === "unverified" ? "executed · effect not observed" : a.status}
            </span>
          </div>
          <div className="detail">
            {a.basis === "analyst" ? <span className="muted">Analyst rationale: </span> : null}
            {a.rationale}
          </div>
          <div className="muted small">
            proposed by {a.proposed_by}
            {a.decided_by && ` · decided by ${a.decided_by}`}
            {a.decision_reason && ` (“${a.decision_reason}”)`}
            {a.supersedes && ` · reconsiders action ${shortId(a.supersedes)}`}
          </div>
          {a.basis === "analyst" && (
            <div className="muted small">
              {a.evidence_event_ids.length
                ? "Incident events involving this target (context, not system evidence):"
                : "No incident event involves this target; it rests on the analyst's judgement."}
            </div>
          )}
          <EventChips ids={a.evidence_event_ids} onFocus={onFocus} />
          {outcome && (
            <div className="detail">
              Own effect ({outcome.outcome}): {outcome.detail} <EventChips ids={outcome.event_ids} onFocus={onFocus} />
            </div>
          )}
          {a.status === "proposed" && (
            <div className="button-row">
              <button
                className="approve"
                disabled={busy || !approver.trim() || !["awaiting_approval", "executing"].includes(state)}
                onClick={() =>
                  run(
                    () => api.approve(a.action_id, { approver, reason: "", generation_id }),
                    `Approved and executed ${a.action_type} ${a.target}`,
                  )
                }
              >
                Approve &amp; execute
              </button>
              <button
                className="reject"
                disabled={busy || !approver.trim()}
                onClick={() =>
                  run(() => api.reject(a.action_id, { approver, reason: "", generation_id }), `Rejected ${a.action_type} ${a.target}`)
                }
              >
                Reject
              </button>
            </div>
          )}
        </div>
        );
      })}
      {!approver.trim() && <p className="warn">Enter your name as approver (top right) to decide.</p>}

      {canAct && (
        <form
          className="custom-action"
          onSubmit={(e) => {
            e.preventDefault();
            void run(
              () =>
                api.createAction(incidentId, {
                  action_type: draft.type,
                  target: draft.target,
                  rationale: draft.rationale,
                  analyst: approver,
                  generation_id,
                }),
              `Proposed ${draft.type} ${draft.target}; it still needs approval`,
            ).then(() => setDraft({ ...draft, target: "", rationale: "" }));
          }}
        >
          <select value={draft.type} onChange={(e) => setDraft({ ...draft, type: e.target.value as Schemas["ActionType"] })}>
            <option value="block_ip">block ip</option>
            <option value="disable_account">disable account</option>
          </select>
          <input
            placeholder={draft.type === "block_ip" ? "IP address" : "account"}
            value={draft.target}
            onChange={(e) => setDraft({ ...draft, target: e.target.value })}
          />
          <input
            placeholder="rationale"
            value={draft.rationale}
            onChange={(e) => setDraft({ ...draft, rationale: e.target.value })}
          />
          <button disabled={busy || !approver.trim() || !draft.target.trim()}>Propose</button>
        </form>
      )}

      <button
        className="verify"
        disabled={busy || state !== "executing" || !executed}
        onClick={() =>
          run(
            () => api.verify(incidentId, { generation_id }),
            "Verification finished: 30 simulated minutes observed after the response",
          )
        }
      >
        <ShieldCheck size={16} /> Verify containment (advance simulation 30 min)
      </button>
    </div>
  );
}

function Verifications({ detail, onFocus }: { detail: Detail; onFocus: (id: string) => void }) {
  if (detail.verifications.length === 0) return null;
  return (
    <div className="panel-block">
      <h3>Verification</h3>
      {[...detail.verifications].reverse().map((v, index) => (
        <div key={`${v.window_end}-${index}`} className={`verification ${v.passed ? "passed" : "failed"}`}>
          <div className="action-head">
            <strong>
              {v.passed ? "Passed" : "Failed"}: {v.window_start.slice(11, 19)}–{v.window_end.slice(11, 19)} UTC
              (simulated)
            </strong>
          </div>
          <div className="muted small">Incident containment</div>
          {v.checks.map((c) => (
            <div key={c.check_id} className={c.passed ? "met" : "unmet"}>
              {c.passed ? <CheckCircle2 size={14} /> : <XCircle size={14} />} {c.description}
              <div className="detail">{c.detail}</div>
              <EventChips ids={c.event_ids} onFocus={onFocus} />
            </div>
          ))}
          {v.action_outcomes.length > 0 && <div className="muted small">Each action's own effect</div>}
          {v.action_outcomes.map((o) => {
            const action = detail.actions.find((a) => a.action_id === o.action_id);
            return (
              <div key={o.action_id} className={o.outcome === "failed" ? "unmet" : o.outcome === "verified" ? "met" : ""}>
                {o.outcome === "verified" ? (
                  <CheckCircle2 size={14} />
                ) : o.outcome === "failed" ? (
                  <XCircle size={14} />
                ) : (
                  <CircleSlash size={14} />
                )}{" "}
                {action ? `${action.action_type.replace("_", " ")} ${action.target}` : shortId(o.action_id)}: {o.outcome}
                <div className="detail">{o.detail}</div>
                <EventChips ids={o.event_ids} onFocus={onFocus} />
              </div>
            );
          })}
        </div>
      ))}
    </div>
  );
}

function Events({ detail, focused }: { detail: Detail; focused: string | null }) {
  return (
    <div className="panel-block">
      <h3>Evidence events ({detail.events.length})</h3>
      <div className="events-table">
        <table>
          <thead>
            <tr>
              <th>event</th>
              <th>time (UTC)</th>
              <th>class / activity</th>
              <th>status</th>
              <th>original line</th>
            </tr>
          </thead>
          <tbody>
            {detail.events.map((e) => (
              <tr
                key={e.event_id}
                id={`event-${e.event_id}`}
                className={e.event_id === focused ? "focused" : undefined}
              >
                <td title={e.event_id}>{shortId(e.event_id)}</td>
                <td>{e.time.slice(11, 19)}</td>
                <td>
                  {e.class_name}/{e.activity}
                </td>
                <td>{e.status}</td>
                <td className="mono">{e.metadata.original}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Audit({ detail }: { detail: Detail }) {
  return (
    <details className="panel-block audit">
      <summary>
        <h3>Audit trail ({detail.audit.length})</h3>
      </summary>
      <ol>
        {detail.audit.map((r) => (
          <li key={r.sequence}>
            <span className="mono">#{r.sequence}</span> {r.time.slice(11, 19)} <strong>{r.actor}</strong>{" "}
            {r.operation} {r.before && `${r.before} → `}
            {r.after} <span className="muted">{r.detail}</span>
          </li>
        ))}
      </ol>
    </details>
  );
}

export function IncidentView({
  detail,
  graph,
  approver,
  onChanged,
}: {
  detail: Detail;
  graph: Schemas["GraphOut"] | null;
  approver: string;
  onChanged: (message: string | null) => Promise<void>;
}) {
  const [focused, setFocused] = useState<string | null>(null);
  const focus = (eventId: string) => {
    setFocused(eventId);
    document.getElementById(`event-${eventId}`)?.scrollIntoView({ behavior: "smooth", block: "center" });
  };
  const { incident } = detail;

  return (
    <div className="incident">
      <div className="incident-head">
        <div>
          <h2>{incident.title}</h2>
          <div className="muted small">
            {incident.incident_id} · {incident.first_seen.slice(11, 19)}–{incident.last_seen.slice(11, 19)} UTC
            (simulated) · {incident.detection_ids.length} detection(s) · {incident.event_ids.length} event(s)
          </div>
        </div>
        <div className="badges">
          <span className={`pill status-${incident.status}`}>incident: {incident.status}</span>
          <span className="pill">investigation: {incident.investigation_state.replace("_", " ")}</span>
          {detail.verdict && <span className={`pill ${detail.verdict}`}>verdict: {detail.verdict}</span>}
        </div>
      </div>

      <div className="incident-grid">
        <div className="col">
          <Hypotheses detail={detail} onFocus={focus} />
          <Actions detail={detail} approver={approver} onChanged={onChanged} onFocus={focus} />
          <Verifications detail={detail} onFocus={focus} />
        </div>
        <div className="col">
          <div className="panel-block">
            <h3>Evidence graph</h3>
            {graph ? (
              <EvidenceGraph graph={graph} focusedEvent={focused} onFocusEvent={focus} />
            ) : (
              <p className="muted">Loading graph…</p>
            )}
          </div>
          <Detections detail={detail} onFocus={focus} />
        </div>
      </div>
      <Events detail={detail} focused={focused} />
      <Audit detail={detail} />
    </div>
  );
}
