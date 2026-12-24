import { human } from "./format";
import { useEffect, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import type { Schemas } from "../api/client";
import { useHoldLive } from "./useLive";
export type Detail = Schemas["IncidentDetail"];
export type Graph = Schemas["GraphOut"];
export type EventRow = Schemas["Event"];
export type Sim = Schemas["SimulationOut"];
export type Summary = Schemas["IncidentSummary"];
export type Inspect = (ids: string[]) => void;
export function State({ value }: { value: string }) {
  const [icon, tone] = ["malicious", "failed", "reopened"].includes(value)
    ? ["◆", "bad"]
    : ["benign", "verified", "resolved", "closed_benign"].includes(value)
      ? ["●", "good"]
      : ["proposed", "awaiting_approval", "pending"].includes(value)
        ? ["○", "wait"]
        : ["executed", "executing"].includes(value)
          ? ["●", "blue"]
          : ["—", "muted"];
  return (
    <strong className={tone}>
      <span aria-hidden>{icon} </span>
      {human(value)}
    </strong>
  );
}
export function Scores({ detail }: { detail: Detail }) {
  return detail.hypotheses.map((h) => (
    <div className="rating" key={h.hypothesis_id}>
      <span>{h.title}</span>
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
  ));
}
export function Modal({ title, children, close }: { title: string; children: ReactNode; close: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useHoldLive();
  useEffect(() => {
    const d = ref.current!;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog ref={ref} aria-label={title} onCancel={close}>
      <div className="row">
        <h2>{title}</h2>
        <button aria-label="Close" onClick={close}>
          <X size={18} />
        </button>
      </div>
      {children}
    </dialog>
  );
}
export function Pager({ page, count, set }: { page: number; count: number; set: (n: number) => void }) {
  return count > 1 ? (
    <div className="tools">
      <button disabled={!page} onClick={() => set(page - 1)}>
        Previous
      </button>
      <span>
        {page + 1} / {count}
      </span>
      <button disabled={page >= count - 1} onClick={() => set(page + 1)}>
        Next
      </button>
    </div>
  ) : null;
}
