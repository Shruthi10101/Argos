import { useEffect, useRef, useState } from "react";
import { API_URL } from "../api/client";

/**
 * Live incident updates over Server-Sent Events (GET /api/live, backend argos_api/live.py).
 *
 * Updates only say what changed; the workspace refetches through the normal endpoints, so every
 * coherence rule of a manual refresh (generation and audit brackets, request tokens) still
 * applies. The stream either replays what a reconnecting client missed (Last-Event-ID or
 * ?after=) or sends `resync`, never a silent gap.
 */
export type Connection = "connecting" | "live" | "reconnecting" | "offline";
export type LiveUpdate = {
  revision: number;
  generation_id: string;
  incident_id: string | null;
  kind: string; // "simulation" | "incident" | "graph"
};
export type LiveEvent =
  /** The stream (re)opened. `reconnect`: an earlier connection of this tab existed. */
  | { type: "connected"; generation: string | null; reconnect: boolean }
  | { type: "update"; update: LiveUpdate }
  /** Updates may have been missed (the API restarted or the client fell too far behind). */
  | { type: "resync"; generation: string | null };

// Open dialogs (an approval being prepared, for example) hold live reloads: a decision the user
// is making never changes under them. Reloads wait and run when the last dialog closes; the
// command they submit is still refused if its simulation was replaced meanwhile.
let holds = 0;
const resumes = new Set<() => void>();
export const liveHeld = () => holds > 0;
export function onLiveResume(resume: () => void): () => void {
  resumes.add(resume);
  return () => {
    resumes.delete(resume);
  };
}
export function useHoldLive() {
  useEffect(() => {
    holds++;
    return () => {
      holds--;
      if (holds === 0) resumes.forEach((resume) => resume());
    };
  }, []);
}

const MAX_DELAY = 30_000;
// Consecutive failed connections before the indicator says live updates are off. The hook keeps
// retrying with backoff either way.
const OFFLINE_AFTER = 3;

function parse<T>(event: Event): T | null {
  try {
    return JSON.parse((event as MessageEvent<string>).data) as T;
  } catch {
    return null;
  }
}

export function useLive(enabled: boolean, onEvent: (event: LiveEvent) => void): Connection {
  const [state, setState] = useState<Connection>("connecting");
  const handler = useRef(onEvent);
  useEffect(() => {
    handler.current = onEvent;
  }, [onEvent]);

  useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") return;
    let source: EventSource | null = null;
    let timer: number | undefined;
    let closed = false;
    let last: number | null = null; // highest revision applied
    let failures = 0;
    // Whether anything may have been missed before this hello: an earlier connection, or a
    // failed attempt (changes made while the first connection could not open).
    let interrupted = false;

    const connect = () => {
      // A manual reconnect resumes with ?after=; the browser's own retries send Last-Event-ID.
      source = new EventSource(API_URL + "/api/live" + (last === null ? "" : "?after=" + last));
      source.addEventListener("hello", (event) => {
        const hello = parse<{ revision: number; generation_id: string | null }>(event);
        if (!hello) return;
        failures = 0;
        setState("live");
        const reconnect = interrupted;
        interrupted = true; // from now on every hello follows a gap
        if (last === null) last = hello.revision;
        handler.current({ type: "connected", generation: hello.generation_id, reconnect });
      });
      source.addEventListener("update", (event) => {
        const update = parse<LiveUpdate>(event);
        if (!update || (last !== null && update.revision <= last)) return;
        last = update.revision;
        handler.current({ type: "update", update });
      });
      source.addEventListener("resync", (event) => {
        const resync = parse<{ revision: number; generation_id: string | null }>(event);
        if (!resync) return;
        last = resync.revision;
        handler.current({ type: "resync", generation: resync.generation_id });
      });
      source.onerror = () => {
        if (closed || !source) return;
        interrupted = true;
        if (source.readyState === EventSource.CONNECTING) {
          // The stream ended (servers close it every few minutes) or dropped; the browser
          // reconnects by itself and resumes from Last-Event-ID.
          setState("reconnecting");
          return;
        }
        // Closed for good, e.g. a 503 while the API or one of its services is unavailable.
        source.close();
        failures++;
        setState(failures >= OFFLINE_AFTER ? "offline" : "reconnecting");
        const ceiling = Math.min(MAX_DELAY, 1000 * 2 ** Math.min(failures - 1, 5));
        timer = window.setTimeout(connect, ceiling / 2 + (Math.random() * ceiling) / 2);
      };
    };
    // Open the stream only once the document has loaded: a long-lived request started earlier
    // can hold the window's load event (and the browser's loading indicator) open.
    const begin = () => {
      if (!closed) connect();
    };
    if (document.readyState === "complete") begin();
    else window.addEventListener("load", begin, { once: true });
    return () => {
      closed = true;
      window.removeEventListener("load", begin);
      source?.close();
      window.clearTimeout(timer);
    };
  }, [enabled]);

  return state;
}
