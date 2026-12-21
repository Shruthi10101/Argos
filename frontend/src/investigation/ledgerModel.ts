import type { Detail, EventRow, Graph } from "./shared";
export function eventTitle(e: EventRow) {
  return [e.class_name.replaceAll("_", " "), e.activity, e.status].join(" · ");
}
export function endpoints(e: EventRow) {
  return [
    e.src_endpoint?.ip,
    e.actor.user,
    e.device?.hostname,
    e.dst_endpoint?.hostname ?? e.dst_endpoint?.ip,
  ]
    .filter(Boolean)
    .join(" → ");
}
// Only consecutive, equivalent events can share a column. Never lose a citation.
export function groupEvents(events: EventRow[], collapse: boolean, detections: Detail["detections"] = []) {
  const citations = new Map<string, string[]>();
  for (const d of detections)
    for (const id of d.event_ids) {
      const names = citations.get(id) ?? [];
      names.push(d.detection_id);
      citations.set(id, names);
    }
  const groups: EventRow[][] = [];
  let previous = "";
  for (const e of events) {
    const key = JSON.stringify([
      e.class_name,
      e.activity,
      e.status,
      e.actor,
      e.device,
      e.src_endpoint,
      e.dst_endpoint,
      e.file,
      e.process,
      e.dns,
      e.finding,
      citations.get(e.event_id),
    ]);
    if (collapse && key === previous) groups[groups.length - 1].push(e);
    else groups.push([e]);
    previous = key;
  }
  return groups;
}
export function ledgerModel(d: Detail, g: Graph) {
  const byId = new Map(d.events.map((e) => [e.event_id, e]));
  const nodes = new Map(g.nodes.map((n) => [n.node_id, n]));
  const links = new Map<string, Set<string>>();
  const lanes = new Map<string, Set<string>>();
  const targets = new Map<string, string>();
  for (const edge of g.edges) {
    if (edge.kind === "TARGETS") targets.set(edge.source, edge.target);
    if (!byId.has(edge.source) || !["host", "ip", "user"].includes(nodes.get(edge.target)?.kind ?? ""))
      continue;
    if (!links.has(edge.source)) links.set(edge.source, new Set());
    links.get(edge.source)!.add(edge.target);
    if (!lanes.has(edge.target)) lanes.set(edge.target, new Set());
    lanes.get(edge.target)!.add(edge.source);
  }
  // Verification events may have no entity edges in the incident graph.
  const events = d.events.filter((e) => links.has(e.event_id));
  const rows = [...lanes].map(([id, ids]) => ({
    node: nodes.get(id)!,
    ids,
    actions: d.actions.filter((a) => targets.get(a.action_id) === id),
  }));
  // Sort by first appearance, then by the role in that event.
  const roleOrder = ["SOURCE", "ACTOR", "DEVICE", "DESTINATION"];
  const order = new Map<string, number>();
  for (const [index, event] of events.entries()) {
    for (const key of links.get(event.event_id) ?? []) {
      if (!order.has(key)) {
        const role = g.edges.find((edge) => edge.source === event.event_id && edge.target === key)?.kind;
        order.set(key, index * 5 + roleOrder.indexOf(role ?? ""));
      }
    }
  }
  rows.sort((a, b) => order.get(a.node.node_id)! - order.get(b.node.node_id)!);
  return { events, links, rows };
}
