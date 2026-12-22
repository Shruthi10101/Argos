import { useMemo, useState } from "react";
import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { shortId, type Schemas } from "../api/client";

type GraphNode = Schemas["GraphNode"];
type GraphEdge = Schemas["GraphEdgeOut"];

// Deterministic layered layout: conclusions on the left, raw evidence and entities on the right.
const COLUMN: Record<GraphNode["kind"], number> = {
  incident: 0,
  hypothesis: 1,
  detection: 1,
  action: 1,
  event: 2,
  technique: 2,
  user: 3,
  host: 3,
  ip: 3,
};
const KIND_ORDER: GraphNode["kind"][] = [
  "incident",
  "hypothesis",
  "detection",
  "action",
  "technique",
  "event",
  "user",
  "host",
  "ip",
];

const KIND_COLOR: Record<GraphNode["kind"], string> = {
  incident: "#f97316",
  hypothesis: "#99afff",
  detection: "#ef7864",
  action: "#78c6a0",
  event: "#64748b",
  technique: "#eab308",
  user: "#38bdf8",
  host: "#2dd4bf",
  ip: "#60a5fa",
};

function nodeLabel(node: GraphNode): string {
  if (node.kind === "event") {
    const time = node.properties.time?.slice(11, 19) ?? "";
    return `${time} ${node.label}`;
  }
  if (node.kind === "hypothesis") return `#${node.properties.rank} ${node.label} (${node.properties.score})`;
  if (node.kind === "action") return `${node.label} [${node.properties.status}]`;
  return node.label;
}

// The selection is stored as IDs and resolved against the graph being shown, so it can never
// display a node or edge that is not in the current graph (for example after a new simulation).
type SelectionRef = { type: "node" | "edge"; id: string } | null;
type Selection = { type: "node"; node: GraphNode } | { type: "edge"; edge: GraphEdge } | null;

function resolve(ref: SelectionRef, byId: Map<string, GraphNode>, edges: GraphEdge[]): Selection {
  if (ref?.type === "node") {
    const node = byId.get(ref.id);
    return node ? { type: "node", node } : null;
  }
  if (ref?.type === "edge") {
    const edge = edges.find((e) => e.id === ref.id);
    return edge && byId.has(edge.source) && byId.has(edge.target) ? { type: "edge", edge } : null;
  }
  return null;
}

export function EvidenceGraph({
  graph,
  focusedEvent,
  onFocusEvent,
}: {
  graph: Schemas["GraphOut"];
  focusedEvent: string | null;
  onFocusEvent: (eventId: string) => void;
}) {
  const [showEvents, setShowEvents] = useState(true);
  const [selectionRef, setSelectionRef] = useState<SelectionRef>(null);
  const byId = useMemo(() => new Map(graph.nodes.map((n) => [n.node_id, n])), [graph]);
  const selection = resolve(selectionRef, byId, graph.edges);
  // One handler for pointer and keyboard activation of a node.
  const choose = (id: string) => {
    const found = byId.get(id);
    if (!found) return;
    setSelectionRef({ type: "node", id: found.node_id });
    if (found.kind === "event") onFocusEvent(found.node_id);
  };

  const { nodes, edges } = useMemo(() => {
    const visible = graph.nodes.filter((n) => showEvents || n.kind !== "event");
    const visibleIds = new Set(visible.map((n) => n.node_id));
    const columns = new Map<number, GraphNode[]>();
    for (const node of [...visible].sort(
      (a, b) =>
        KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) ||
        (a.properties.time ?? "").localeCompare(b.properties.time ?? "") ||
        a.label.localeCompare(b.label),
    )) {
      const col = COLUMN[node.kind];
      columns.set(col, [...(columns.get(col) ?? []), node]);
    }
    const tallest = Math.max(...[...columns.values()].map((c) => c.length));
    const flowNodes: Node[] = [];
    for (const [col, members] of columns) {
      const offset = ((tallest - members.length) * 46) / 2;
      members.forEach((node, row) => {
        const focused = node.node_id === focusedEvent;
        flowNodes.push({
          id: node.node_id,
          position: { x: col * 300, y: offset + row * 46 },
          className: `kind-${node.kind}`,
          data: { label: nodeLabel(node) },
          style: {
            width: 240,
            fontSize: 11,
            padding: "6px 8px",
            background: "#1a1d20",
            color: "#eeece7",
            border: `${focused ? 3 : 1.5}px solid ${KIND_COLOR[node.kind]}`,
            boxShadow: focused ? `0 0 12px ${KIND_COLOR[node.kind]}` : undefined,
            borderRadius: 4,
            textAlign: "left",
            whiteSpace: "nowrap",
            overflow: "hidden",
            textOverflow: "ellipsis",
          },
        });
      });
    }
    const flowEdges: Edge[] = graph.edges
      .filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target))
      .map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        style: { stroke: e.kind === "SUPPORTED_BY" ? "#99afff" : "#475569", strokeWidth: 1 },
        markerEnd: { type: MarkerType.ArrowClosed, width: 12, height: 12 },
      }));
    return { nodes: flowNodes, edges: flowEdges };
  }, [graph, showEvents, focusedEvent]);

  return (
    <div className="graph-wrap">
      <div className="graph-toolbar">
        <div className="legend">
          {KIND_ORDER.map((kind) => (
            <span key={kind}>
              <i style={{ background: KIND_COLOR[kind] }} /> {kind}
            </span>
          ))}
        </div>
        <label className="toggle">
          <input type="checkbox" checked={showEvents} onChange={(e) => setShowEvents(e.target.checked)} />
          Event nodes
        </label>
      </div>
      <div
        className="graph-canvas"
        onKeyDown={(e) => {
          // React Flow only selects a focused node on Enter or Space; treat that as a click.
          if (e.key !== "Enter" && e.key !== " ") return;
          const node = (e.target as HTMLElement).closest<HTMLElement>(".react-flow__node");
          if (!node?.dataset.id) return;
          e.preventDefault();
          choose(node.dataset.id);
        }}
      >
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          minZoom={0.1}
          nodesConnectable={false}
          onNodeClick={(_, node) => choose(node.id)}
          onEdgeClick={(_, edge) => setSelectionRef({ type: "edge", id: edge.id })}
          colorMode="dark"
        >
          <Background gap={24} color="#1e293b" />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <div className="graph-detail" data-testid="graph-detail">
        {!selection && (
          <span className="muted">Click a node or edge to see what it is and which events support it.</span>
        )}
        {selection?.type === "node" && (
          <>
            <strong>{selection.node.kind}</strong> {selection.node.label}
            {Object.entries(selection.node.properties).map(([key, value]) => (
              <div key={key} className="prop">
                <span>{key}</span> {value}
              </div>
            ))}
          </>
        )}
        {selection?.type === "edge" && (
          <>
            <strong>{selection.edge.kind}</strong> {byId.get(selection.edge.source)?.label} →{" "}
            {byId.get(selection.edge.target)?.label}
            {selection.edge.properties.basis === "analyst" && (
              <div className="prop">
                <span>basis</span> analyst decision, not derived from events
              </div>
            )}
            <div className="prop">
              <span>supporting events</span>
              {selection.edge.event_ids.length === 0 && <span className="muted"> none</span>}
              {selection.edge.event_ids.map((eventId) => (
                <button key={eventId} className="event-chip" onClick={() => onFocusEvent(eventId)}>
                  {shortId(eventId)}
                </button>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
