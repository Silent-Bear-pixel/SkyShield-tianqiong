import { describe, expect, it } from "vitest"
import { collapseDigestGraph, computeLayout, explorationEdgeKey, explorationNeighborhood, explorationPorts, graphTopologyKey, prepareExplorationGraph } from "./exploration-layout"
import type { Edge, TaskNode } from "@/types/artex-ai.types"

const node = (id: string, type: TaskNode["type"], state = "open", extra: Partial<TaskNode> = {}): TaskNode => ({ id, type, state, priority: 0, payload: JSON.stringify({ summary: id }), origin: "mainagent", ts: "2026-11-25T00:00:00Z", ...extra })

describe("exploration graph layout", () => {
  it("retains branches, shared facts, multiple supporting facts and converging goals", () => {
    const nodes = [node("root", "fact", "origin"), ...["a", "b", "c"].map(id => node(id, "intent")), ...["shared", "f2", "f3"].map(id => node(id, "fact", "confirmed")), ...["v1", "v2", "v3"].map(id => node(id, "finding")), node("goal", "goal")]
    const edges: Edge[] = [
      ...["a", "b", "c"].map(dst => ({ src: "root", dst, rel: "derived_from" as const })),
      { src: "a", dst: "shared", rel: "yields" }, { src: "b", dst: "shared", rel: "yields" },
      { src: "a", dst: "f2", rel: "yields" }, { src: "c", dst: "f3", rel: "yields" },
      { src: "shared", dst: "v1", rel: "derived_from" }, { src: "shared", dst: "v2", rel: "derived_from" },
      { src: "f2", dst: "v1", rel: "derived_from" }, { src: "f2", dst: "v2", rel: "derived_from" },
      { src: "f3", dst: "v3", rel: "derived_from" },
      { src: "v1", dst: "goal", rel: "proves" }, { src: "v2", dst: "goal", rel: "proves" },
    ]
    const view = prepareExplorationGraph(nodes, edges)
    expect(view.viewNodes).toEqual(nodes)
    expect(view.viewEdges).toEqual(edges)
    expect(view.viewNodes.filter(n => n.id === "shared")).toHaveLength(1)
    const positions = computeLayout(nodes, edges), ports = explorationPorts(nodes, edges, positions)
    expect(ports.get("shared")?.inputs).toHaveLength(2)
    expect(ports.get("shared")?.outputs).toHaveLength(2)
    expect(ports.get("v1")?.inputs).toHaveLength(2)
    expect(new Set(ports.get("shared")?.inputs.map(p => p.top)).size).toBe(2)
    expect(explorationPorts(nodes, [...edges].reverse(), positions)).toEqual(ports)
    for (const edge of edges) {
      expect(ports.get(edge.src)?.outputs.some(p => p.id === `output:${explorationEdgeKey(edge)}`)).toBe(true)
      expect(ports.get(edge.dst)?.inputs.some(p => p.id === `input:${explorationEdgeKey(edge)}`)).toBe(true)
    }
    const related = explorationNeighborhood(edges, "shared")
    expect([...related.nodes].sort()).toEqual(["root", "a", "b", "shared", "v1", "v2", "goal"].sort())
    expect(related.nodes.has("c")).toBe(false)
    expect(view.viewNodes).toHaveLength(11) // highlighting leaves unrelated branches rendered
    expect(related.edges.size).toBe(8)
    const cyclic = explorationNeighborhood([...edges, { src: "v1", dst: "a", rel: "derived_from" }], "shared")
    expect(cyclic.nodes.has("f2")).toBe(true)
  })
  it("keeps genuine lineage without inventing membership links for orphans", () => {
    const summary = JSON.stringify({ summary: "audit" })
    const nodes = [node("1", "begin", "open", { payload: summary }), node("2", "fact", "origin", { payload: summary }), node("3", "intent"), node("4", "finding"), node("5", "fact", "confirmed", { inherited: true })]
    const edges: Edge[] = [{ src: "2", dst: "3", rel: "derived_from" }, { src: "missing", dst: "4", rel: "yields" }]
    const view = prepareExplorationGraph(nodes, edges)
    expect(view.viewNodes.map(n => n.id)).toEqual(["2", "3", "4", "5"])
    expect(view.viewEdges).toEqual([{ src: "2", dst: "3", rel: "derived_from" }])
    expect(view.unlinkedCount).toBe(2)
    expect(edges).toHaveLength(2) // presentation must not mutate the stored graph
  })
  it("orders start, goal, intents, facts, findings and end independent of creation order", () => {
    const nodes = [node("goal", "goal"), node("root", "fact", "origin"), node("intent", "intent"), node("fact", "fact", "confirmed"), node("finding", "finding"), node("hint", "hint"), node("end", "end")]
    const edges: Edge[] = [
      { src: "root", dst: "goal", rel: "spawns" }, { src: "root", dst: "intent", rel: "derived_from" },
      { src: "intent", dst: "fact", rel: "yields" }, { src: "intent", dst: "finding", rel: "yields" },
      { src: "fact", dst: "finding", rel: "derived_from" }, { src: "fact", dst: "hint", rel: "derived_from" },
      { src: "finding", dst: "goal", rel: "proves" }, { src: "hint", dst: "intent", rel: "derived_from" },
    ]
    const view = prepareExplorationGraph(nodes, edges)
    expect(view.auxiliaryEdges).toEqual([{ ...edges[3], auxiliary: "provenance" }])
    expect(view.viewEdges).toContainEqual(edges[7]) // actual feedback is retained
    const positions = computeLayout(view.viewNodes, view.viewEdges)
    const xs = ["root", "goal", "intent", "fact", "finding", "end"].map(id => positions.get(id)!.x)
    expect(xs).toEqual([0, 380, 760, 1140, 1520, 1900])
    expect(positions.get("hint")!.x).toBe(positions.get("finding")!.x)
  })
  it("allows a negative finding fact to prove a goal without manufacturing a vulnerability", () => {
    const nodes = [node("1", "fact", "confirmed"), node("2", "goal")]
    const edges: Edge[] = [{ src: "1", dst: "2", rel: "proves" }]
    const view = prepareExplorationGraph(nodes, edges)
    expect(view.viewNodes).toHaveLength(2)
    expect(view.viewEdges).toEqual(edges)
    expect(computeLayout(nodes, edges).get("2")!.x).toBe(380)
  })
  it("rewires digest members and removes invalid, duplicate and self edges", () => {
    const nodes = [node("1", "fact", "origin"), node("2", "intent"), node("3", "digest", "active"), node("4", "finding")]
    const edges: Edge[] = [{ src: "3", dst: "2", rel: "covers" }, { src: "1", dst: "2", rel: "derived_from" }, { src: "2", dst: "4", rel: "yields" }, { src: "4", dst: "2", rel: "derived_from" }]
    const view = collapseDigestGraph(nodes, edges)
    expect(view.viewNodes.map(n => n.id)).toEqual(["1", "3", "4"])
    expect(view.viewEdges).toEqual([{ src: "1", dst: "3", rel: "derived_from" }, { src: "3", dst: "4", rel: "yields" }])
  })
  it("relayouts growing graphs without overlapping 260 by 148 cards", () => {
    const nodes = [node("1", "fact", "origin"), node("2", "intent"), node("3", "finding")]
    const edges: Edge[] = [{ src: "1", dst: "2", rel: "derived_from" }, { src: "2", dst: "3", rel: "yields" }]
    const initial = computeLayout(nodes, edges)
    const added = [...nodes, node("4", "intent"), node("5", "fact")]
    const nextEdges: Edge[] = [...edges, { src: "1", dst: "4", rel: "derived_from" }, { src: "4", dst: "5", rel: "yields" }]
    const next = computeLayout(added, nextEdges)
    expect(graphTopologyKey(nodes, edges)).not.toBe(graphTopologyKey(added, nextEdges))
    expect(initial.get("1")).not.toEqual(next.get("1"))
    const points = [...next.values()]
    points.forEach((a, i) => points.slice(i + 1).forEach(b => expect(Math.abs(a.x - b.x) >= 260 || Math.abs(a.y - b.y) >= 148).toBe(true)))
    expect(next.get("1")!.x).toBeLessThan(next.get("2")!.x)
    expect(next.get("2")!.x).toBeLessThan(next.get("3")!.x)
    expect(graphTopologyKey(nodes, edges)).toBe(graphTopologyKey(nodes.map(n => n.type === "intent" ? { ...n, state: "done" } : n), [...edges].reverse()))
  })
  it("positions cycles finitely without losing the real edges", () => {
    const nodes = [node("1", "intent"), node("2", "fact"), node("3", "finding")]
    const edges: Edge[] = [{ src: "1", dst: "2", rel: "yields" }, { src: "2", dst: "3", rel: "derived_from" }, { src: "3", dst: "1", rel: "derived_from" }]
    const view = prepareExplorationGraph(nodes, edges)
    expect(view.viewEdges).toHaveLength(3)
    for (const point of computeLayout(view.viewNodes, view.viewEdges).values()) expect(Number.isFinite(point.x + point.y)).toBe(true)
  })
})
