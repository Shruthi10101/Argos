import { useEffect, useRef, useState } from "react";
import { api, ApiError, shortId, type Schemas } from "../api/client";
import { Chips } from "./Evidence";
import { clock, human } from "./format";
import { Modal, State, type Detail, type Inspect } from "./shared";
import type { Command } from "./useWorkspace";

type Decision = { kind: "approve" | "reject"; action: Schemas["Action"] } | { kind: "propose" };
export type Commands = {
  name: string;
  rename: (name: string) => void;
  // Bound to the incident and generation this view shows (useWorkspace).
  command: Command;
};
export function Response({ d, inspect, name, rename, command }: Commands & { d: Detail; inspect: Inspect }) {
  const [decision, choose] = useState<Decision | null>(null),
    [busy, wait] = useState(false),
    [error, fail] = useState("");
  const { incident, generation_id } = d,
    id = incident.incident_id;
  const report = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (d.verifications.length) report.current?.scrollTo({ top: 0 });
  }, [d.verifications.length]);
  const canAct = ["awaiting_approval", "executing"].includes(incident.investigation_state);
  const outcomes = new Map(
    d.verifications.flatMap((v) => v.action_outcomes.map((o) => [o.action_id, o] as const)),
  );
  async function run(work: () => Promise<unknown>) {
    if (busy) return;
    wait(true);
    fail("");
    try {
      await work();
      // The user may have moved to another incident or simulation meanwhile: then do nothing.
      if (!command.live()) return;
      choose(null);
      await command.settle();
    } catch (e) {
      if (!command.live()) return;
      // A refusal for a replaced simulation is settled like a success: the reconciling load
      // reports the replacement, unless a newer load already shows another generation.
      if (e instanceof ApiError && e.status === 409 && /generation|replaced/i.test(e.message))
        await command.settle();
      else fail(e instanceof Error ? e.message : "Command failed. Refresh to check the current state.");
    } finally {
      wait(false);
    }
  }
  function submit(form: FormData) {
    if (!decision) return;
    const reason = String(form.get("reason") ?? "").trim(),
      approver = name.trim();
    if (!approver) {
      fail("Enter a name.");
      return;
    }
    if (decision.kind === "propose")
      void run(() =>
        api.createAction(id, {
          generation_id,
          action_type: form.get("type") as Schemas["ActionType"],
          target: String(form.get("target")).trim(),
          analyst: approver,
          rationale: reason,
        }),
      );
    else void run(() => api[decision.kind](decision.action.action_id, { approver, reason, generation_id }));
  }
  return (
    <div className="response page" ref={report}>
      {[...d.verifications].reverse().map((v, i) => (
        <details key={v.window_end} open={i === 0} className={"result " + (v.passed ? "pass" : "fail")}>
          <summary>
            <strong className={v.passed ? "good" : "bad"}>
              {v.passed ? "✓ Verification passed" : "◆ Verification failed, incident reopened"}
            </strong>{" "}
            ·{" "}
            <time>
              {clock(v.window_start)}–{clock(v.window_end)} UTC
            </time>{" "}
            · {v.checks.filter((x) => !x.passed).length} of {v.checks.length} checks failed
          </summary>
          {v.checks.map((x) => (
            <div className="row line" key={x.check_id}>
              <div>
                <State value={x.passed ? "verified" : "failed"} /> {x.description}
                <p>{x.detail}</p>
              </div>
              <Chips ids={x.event_ids} inspect={inspect} />
            </div>
          ))}
          {v.action_outcomes.map((x) => (
            <div className="row line" key={x.action_id}>
              <span>
                <State value={x.outcome} /> {x.detail}
              </span>
              <Chips ids={x.event_ids} inspect={inspect} />
            </div>
          ))}
        </details>
      ))}
      <div className="row">
        <h2>Response actions</h2>
        {(canAct || incident.investigation_state === "assessed") && (
          <button
            className="btn"
            disabled={busy}
            onClick={() => {
              fail("");
              choose({ kind: "propose" });
            }}
          >
            + Propose an action
          </button>
        )}
      </div>
      {!d.actions.length && <p>No actions proposed.</p>}
      {d.actions.map((action) => {
        const a = action,
          outcome = outcomes.get(a.action_id);
        return (
          <article key={a.action_id} className="action">
            <div className="row">
              <strong className="mono">
                {human(a.action_type)} {a.target}
              </strong>
              <State value={a.status} />
              {outcome?.outcome === "unverified" && " · effect not observed"}{" "}
              <span className="stamp">Simulated</span>
              <span className="spacer" />
              {canAct && a.status === "proposed" && (
                <>
                  <button
                    disabled={busy}
                    className="btn"
                    onClick={() => {
                      fail("");
                      choose({ kind: "reject", action });
                    }}
                  >
                    Reject
                  </button>
                  <button
                    disabled={busy}
                    className="primary"
                    onClick={() => {
                      fail("");
                      choose({ kind: "approve", action });
                    }}
                  >
                    Approve &amp; run
                  </button>
                </>
              )}
            </div>
            <p>
              {a.basis === "analyst" ? "Analyst rationale · " : ""}
              {a.rationale}
            </p>
            {outcome && <p>{outcome.detail}</p>}
            <div className="row">
              <span>
                Proposed by {a.proposed_by}
                {a.decided_by && " · decided by " + a.decided_by} {a.decision_reason}
                {a.supersedes && " · reconsiders " + shortId(a.supersedes)}
              </span>
              {a.evidence_event_ids.length ? (
                <Chips ids={a.evidence_event_ids} inspect={inspect} />
              ) : (
                <span>No incident events involving this target</span>
              )}
            </div>
          </article>
        );
      })}
      {canAct && (
        <div className="tools">
          <button
            className="btn"
            disabled={busy || incident.investigation_state !== "executing"}
            onClick={() => run(() => api.verify(id, { generation_id }))}
          >
            Verify containment · advance 30 simulated min
          </button>
          Checks incident containment and each action separately.
        </div>
      )}
      {error && !decision && (
        <p role="alert" className="bad">
          {error}
        </p>
      )}
      {decision && (
        <Modal
          title={
            decision.kind === "approve"
              ? "Approve action"
              : decision.kind === "reject"
                ? "Reject action"
                : "Propose action"
          }
          close={() => {
            if (!busy) {
              choose(null);
              fail("");
            }
          }}
        >
          <form
            className="decision"
            onSubmit={(e) => {
              e.preventDefault();
              submit(new FormData(e.currentTarget));
            }}
          >
            {decision.kind === "propose" ? (
              <>
                <label>
                  Action
                  <select name="type">
                    <option value="block_ip">Block IP</option>
                    <option value="disable_account">Disable account</option>
                  </select>
                </label>
                <label>
                  Target
                  <input required maxLength={200} name="target" placeholder="IP address or account" />
                </label>
                <p>
                  Creates a proposal only. Reconsidering a rejected or failed action requires a new approval.
                </p>
              </>
            ) : (
              <>
                <strong className="mono">
                  {decision.action.action_type} {decision.action.target}
                </strong>
                <p>{decision.action.rationale}</p>
              </>
            )}
            <div className="stamp">Simulated</div>
            <p>
              {decision.kind === "approve"
                ? "Runs immediately in the simulator only. Verify afterward to advance the simulated clock by 30 minutes and check its effect."
                : decision.kind === "reject"
                  ? "Records a rejection without execution."
                  : "No real system is affected."}
            </p>
            <label>
              {decision.kind === "propose" ? "Analyst" : "Approver"} · self-declared
              <input
                placeholder="your name"
                required
                maxLength={100}
                value={name}
                onChange={(e) => rename(e.target.value)}
              />
            </label>
            <label>
              Reason (recorded in the audit trail)
              <textarea name="reason" maxLength={500} rows={3} />
            </label>
            {error && (
              <p role="alert" className="bad">
                {error}
              </p>
            )}
            <div className="decision-footer">
              <button
                type="button"
                disabled={busy}
                className="btn"
                onClick={() => {
                  choose(null);
                  fail("");
                }}
              >
                Cancel
              </button>
              <button className="primary" disabled={!name.trim() || busy}>
                {decision.kind === "approve"
                  ? "Approve & run (simulated)"
                  : decision.kind === "reject"
                    ? "Confirm rejection"
                    : "Propose"}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
