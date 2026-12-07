import type { Edge, TaskNode } from "@/types/artex-ai.types";

export type GraphViewEdge = Edge & { auxiliary?: "planning" | "provenance" };

// collapseDigestGraph contracts each active digest's covered members into the
// digest super-node: the members are dropped from the rendered set and every
// edge touching a member is rewired onto its digest (member→member internal
// edges collapse to a self-loop and are dropped; the resulting edges are
// deduped by src+rel+dst). covers edges are structural and never drawn.
// Superseded digests (no covers edges) are dropped entirely. A graph with no
// active digest passes through unchanged. The full node list is kept by the
// caller so the detail drawer can still resolve a folded member by id.
export function collapseDigestGraph(nodes: TaskNode[], edges: GraphViewEdge[]): { viewNodes: TaskNode[]; viewEdges: GraphViewEdge[] } {
  const activeDigests = new Set(
    nodes.filter((n) => n.type === "digest" && n.state === "active").map((n) => n.id),
  );
  const memberToDigest = new Map<string, string>();
  for (const e of edges) {
    if (e.rel === "covers" && activeDigests.has(e.src)) memberToDigest.set(e.dst, e.src);
  }
  const viewNodes = nodes.filter((n) =>
    n.type === "digest" ? n.state === "active" : !memberToDigest.has(n.id),
  );
  const remap = (id: string) => memberToDigest.get(id) ?? id;
  const seen = new Set<string>();
  const rewired: GraphViewEdge[] = [];
  // src+dst of every rewired yields edge, so the inverse derived_from can be dropped.
  const produced = new Set<string>();
  for (const e of edges) {
    if (e.rel === "covers") continue;
    const src = remap(e.src);
    const dst = remap(e.dst);
    if (src === dst) continue;
    const key = `${src}\u0000${e.rel}\u0000${dst}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (e.rel === "yields") produced.add(`${src} ${dst}`);
    rewired.push(src === e.src && dst === e.dst ? e : { ...e, src, dst });
  }
  // yields(A→B) and derived_from(B→A) are inverse relations: a finding is
  // yielded by one intent but derived_from other intents, so the raw graph has
  // no 2-cycle. Folding those distinct intents into one digest collapses both
  // onto the digest↔member pair, leaving a redundant reverse edge the layered
  // layout draws as an overlapping back-edge. Drop each derived_from whose
  // reverse yields exists, keeping the production direction (→member).
  const viewEdges = rewired.filter(
    (e) => !(e.rel === "derived_from" && produced.has(`${e.dst} ${e.src}`)),
  );
  return { viewNodes, viewEdges };
}

const COL_W = 380;
const ROW_H = 180;

function pushMap(m: Map<string, string[]>, k: string, v: string) {
  const a = m.get(k);
  if (a) a.push(v);
  else m.set(k, [v]);
}

export const explorationStages = ["起点", "目标", "意图", "事实", "漏洞 / 提示", "结束"] as const;

export function explorationStage(node: TaskNode): number {
  if (node.type === "begin" || node.type === "task" || node.type === "fact" && node.state === "origin") return 0;
  if (node.type === "goal") return 1;
  if (node.type === "intent") return 2;
  if (node.type === "fact" || node.type === "digest") return 3;
  if (node.type === "finding" || node.type === "hint") return 4;
  return 5;
}

// Goals define the task before exploration; an end is a lifecycle event, never
// proof of success. Feedback into a new intent stays a return edge.
export function computeLayout(nodes: TaskNode[], edges: GraphViewEdge[]): Map<string, { x: number; y: number }> {
  const order = nodes.map(n => n.id);
  const layer = new Map(nodes.map(n => [n.id, explorationStage(n)]));
  const valid = edges.filter(e => layer.has(e.src) && layer.has(e.dst) && !e.auxiliary);
  const maxLayer = explorationStages.length - 1;
  const columns: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const id of order) columns[layer.get(id) ?? 0].push(id);

  const colIndexOf = new Map<string, number>();
  columns.forEach((ids, c) => ids.forEach((id) => colIndexOf.set(id, c)));
  const neighbors = new Map<string, string[]>();
  for (const e of valid) {
    const cs = colIndexOf.get(e.src);
    const cd = colIndexOf.get(e.dst);
    if (cs === undefined || cd === undefined || Math.abs(cs - cd) !== 1) continue;
    pushMap(neighbors, e.src, e.dst);
    pushMap(neighbors, e.dst, e.src);
  }
  const sweep = (dir: 1 | -1) => {
    const start = dir === 1 ? 1 : columns.length - 2;
    const end = dir === 1 ? columns.length : -1;
    for (let c = start; c !== end; c += dir) {
      const ref = c - dir;
      const refIndex = new Map(columns[ref].map((id, i) => [id, i]));
      const scored = columns[c].map((id, i) => {
        const ns = (neighbors.get(id) ?? [])
          .map((nid) => refIndex.get(nid))
          .filter((v): v is number => v !== undefined);
        const bary = ns.length ? ns.reduce((a, b) => a + b, 0) / ns.length : i;
        return { id, bary, i };
      });
      scored.sort((a, b) => a.bary - b.bary || a.i - b.i);
      columns[c] = scored.map((s) => s.id);
    }
  };
  for (let iter = 0; iter < 4; iter++) {
    sweep(1);
    sweep(-1);
  }

  const maxCount = Math.max(1, ...columns.map((c) => c.length));
  const midline = ((maxCount - 1) * ROW_H) / 2;
  const pos = new Map<string, { x: number; y: number }>();
  columns.forEach((ids, c) => {
    const startY = midline - ((ids.length - 1) * ROW_H) / 2;
    ids.forEach((id, i) => pos.set(id, { x: c * COL_W, y: startY + i * ROW_H }));
  });
  return pos;
}


// Task creation edges and redundant producer edges are available separately.
// Never manufacture reasoning edges to fill gaps in historical records.
export function prepareExplorationGraph(nodes: TaskNode[], edges: Edge[]) {
  const origin = nodes.find(n => n.type === "fact" && n.state === "origin" && !n.inherited);
  const aliases = new Map<string, string>();
  if (origin) {
    const summary = (n: TaskNode) => { try { return JSON.parse(n.payload || "{}").summary; } catch { return undefined; } };
    for (const n of nodes) {
      if (n.type === "begin" && !n.inherited && summary(n) && summary(n) === summary(origin)) aliases.set(n.id, origin.id);
    }
  }
  const remap = (id: string) => aliases.get(id) ?? id;
  const folded = collapseDigestGraph(nodes.filter(n => !aliases.has(n.id)), edges.map(e => ({ ...e, src: remap(e.src), dst: remap(e.dst) })));
  const ids = new Set(folded.viewNodes.map(n => n.id));
  const seen = new Set<string>();
  const viewEdges = folded.viewEdges.filter(e => {
    const key = `${e.src}:${e.rel}:${e.dst}`;
    if (e.src === e.dst || !ids.has(e.src) || !ids.has(e.dst) || seen.has(key)) return false;
    seen.add(key); return true;
  });
  const byID = new Map(folded.viewNodes.map(n => [n.id, n]));
  const yields = new Set(viewEdges.filter(e => e.rel === "yields").map(e => `${e.src}:${e.dst}`));
  const factsByResult = new Map<string, string[]>();
  for (const edge of viewEdges) {
    if (edge.rel === "derived_from" && byID.get(edge.src)?.type === "fact" && byID.get(edge.src)?.state !== "origin") pushMap(factsByResult, edge.dst, edge.src);
  }
  const auxiliaryEdges: GraphViewEdge[] = [];
  const reasoning = viewEdges.filter(edge => {
    const src = byID.get(edge.src)!, dst = byID.get(edge.dst)!;
    if (explorationStage(src) === 0 && dst.type === "intent" && viewEdges.some(e => e.dst === dst.id && e.rel === "scope")) {
      auxiliaryEdges.push({ ...edge, auxiliary: "provenance" }); return false;
    }
    if (edge.rel === "yields" && src.type === "intent" && (dst.type === "finding" || dst.type === "hint") && factsByResult.get(dst.id)?.some(id => yields.has(`${src.id}:${id}`))) {
      auxiliaryEdges.push({ ...edge, auxiliary: "provenance" }); return false;
    }
    return true;
  });
  const linked = new Set(reasoning.flatMap(e => [e.src, e.dst]));
  const unlinkedCount = folded.viewNodes.filter(n => explorationStage(n) !== 0 && n.type !== "end" && !linked.has(n.id)).length;
  return { viewNodes: folded.viewNodes, viewEdges: reasoning, auxiliaryEdges, unlinkedCount };
}

export function graphTopologyKey(nodes: TaskNode[], edges: GraphViewEdge[]) {
  return JSON.stringify([nodes.map(n => `${n.id}:${explorationStage(n)}`).sort(), edges.map(e => `${e.src}:${e.rel}:${e.dst}`).sort()]);
}

export function explorationEdgeKey(edge: Edge) {
  return `${edge.src}-${edge.rel}-${edge.dst}`;
}

export type ExplorationPort = { id: string; top: number };

// Each relation has its own attachment point. Shared facts remain one node,
// with several incoming/outgoing ports instead of overlapping edge endpoints.
export function explorationPorts(nodes: TaskNode[], edges: Edge[], positions: Map<string, { x: number; y: number }>) {
  const result = new Map<string, { inputs: ExplorationPort[]; outputs: ExplorationPort[] }>();
  const incoming = new Map<string, Edge[]>(), outgoing = new Map<string, Edge[]>();
  for (const edge of edges) {
    incoming.set(edge.dst, [...(incoming.get(edge.dst) ?? []), edge]);
    outgoing.set(edge.src, [...(outgoing.get(edge.src) ?? []), edge]);
  }
  const ports = (relations: Edge[], side: "input" | "output") => relations
    .sort((a, b) => (positions.get(side === "input" ? a.src : a.dst)?.y ?? 0) - (positions.get(side === "input" ? b.src : b.dst)?.y ?? 0) || explorationEdgeKey(a).localeCompare(explorationEdgeKey(b)))
    .map((edge, i, all) => ({ id: `${side}:${explorationEdgeKey(edge)}`, top: 20 + 60 * (i + 1) / (all.length + 1) }));
  for (const node of nodes) result.set(node.id, { inputs: ports(incoming.get(node.id) ?? [], "input"), outputs: ports(outgoing.get(node.id) ?? [], "output") });
  return result;
}

// Highlight ancestors and descendants separately. Traversing an ancestor's
// other children would incorrectly highlight every sibling through the root.
// This returns membership only; it never filters the displayed graph.
export function explorationNeighborhood(edges: Edge[], selected: string) {
  const nodes = new Set([selected]), links = new Set<string>();
  for (const direction of ["upstream", "downstream"] as const) {
    const neighbors = new Map<string, Edge[]>();
    for (const edge of edges) {
      if ((edge.rel === "scope" || edge.rel === "concludes") && edge.src !== selected && edge.dst !== selected) continue;
      const key = direction === "upstream" ? edge.dst : edge.src;
      neighbors.set(key, [...(neighbors.get(key) ?? []), edge]);
    }
    const visited = new Set([selected]), queue = [selected];
    for (let i = 0; i < queue.length; i++) for (const edge of neighbors.get(queue[i]) ?? []) {
      links.add(explorationEdgeKey(edge));
      const next = direction === "upstream" ? edge.src : edge.dst;
      nodes.add(next);
      if (!visited.has(next)) { visited.add(next); queue.push(next); }
    }
  }
  for (const edge of edges) {
    if (edge.rel === "scope" && nodes.has(edge.dst) || edge.rel === "concludes" && nodes.has(edge.src)) {
      nodes.add(edge.src); nodes.add(edge.dst); links.add(explorationEdgeKey(edge));
    }
  }
  return { nodes, edges: links };
}
