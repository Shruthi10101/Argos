// Typed client for the Argos API. Types come from src/api/schema.d.ts, which is generated from
// the backend's OpenAPI schema (npm run gen:api); do not hand-write API types.
import type { components } from "./schema";

export type Schemas = components["schemas"];

// Set VITE_API_URL at build time for deployment (e.g. https://argos-api.onrender.com).
export const API_URL = (import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000").replace(/\/$/, "");

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function detailMessage(body: unknown, status: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail
        .map((item) => (item && typeof item === "object" && "msg" in item ? String(item.msg) : ""))
        .filter(Boolean)
        .join("; ");
    }
  }
  return `Request failed (${status})`;
}

async function request<T>(path: string, init?: { method: "POST"; body?: unknown }): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    method: init?.method ?? "GET",
    headers: init?.body === undefined ? undefined : { "Content-Type": "application/json" },
    body: init?.body === undefined ? undefined : JSON.stringify(init.body),
  });
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) throw new ApiError(response.status, detailMessage(body, response.status));
  return body as T;
}

const post = (body?: unknown) => ({ method: "POST" as const, body });
const id = (value: string) => encodeURIComponent(value);

export const api = {
  audit: () => request<Schemas["AuditRecord"][]>("/api/audit"),
  scenarios: () => request<Schemas["ScenarioOut"][]>("/api/scenarios"),
  runSimulation: (body: Schemas["SimulationRequest"]) =>
    request<Schemas["SimulationOut"]>("/api/simulations", post(body)),
  currentSimulation: () => request<Schemas["SimulationOut"]>("/api/simulations/current"),
  incidents: () => request<Schemas["IncidentSummary"][]>("/api/incidents"),
  incident: (incidentId: string) =>
    request<Schemas["IncidentDetail"]>(`/api/incidents/${id(incidentId)}`),
  graph: (incidentId: string) => request<Schemas["GraphOut"]>(`/api/incidents/${id(incidentId)}/graph`),
  approve: (actionId: string, body: Schemas["DecisionRequest"]) =>
    request<Schemas["Action"]>(`/api/actions/${id(actionId)}/approve`, post(body)),
  reject: (actionId: string, body: Schemas["DecisionRequest"]) =>
    request<Schemas["Action"]>(`/api/actions/${id(actionId)}/reject`, post(body)),
  createAction: (incidentId: string, body: Schemas["ActionCreateRequest"]) =>
    request<Schemas["Action"]>(`/api/incidents/${id(incidentId)}/actions`, post(body)),
  verify: (incidentId: string, body: Schemas["VerifyRequest"]) =>
    request<Schemas["VerifyOut"]>(`/api/incidents/${id(incidentId)}/verify`, post(body)),
  analyze: (body: Schemas["LogRequest"]) => request<Schemas["ArgosResponse"]>("/analyze", post(body)),
};

export const shortId = (value: string) => value.slice(0, 8);
