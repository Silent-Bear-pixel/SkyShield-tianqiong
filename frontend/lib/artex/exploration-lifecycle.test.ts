import { describe, expect, it } from "vitest"
import type { Edge, TaskNode } from "@/types/artex-ai.types"
import { withExplorationLifecycle } from "./exploration-lifecycle"
import { computeLayout, prepareExplorationGraph } from "./exploration-layout"
const node = (id: string, type: TaskNode["type"], state = "done"): TaskNode => ({ id, type, state, payload: JSON.stringify({ text: "审计" }), priority: 0, ts: "2026-11-26T00:00:00Z", origin: "fixture" })
const nodes = [node("root", "fact", "origin"), node("goal", "goal", "open"), node("a", "intent"), node("b", "intent"), node("shared", "fact"), node("v1", "finding"), node("v2", "finding")]
const edges: Edge[] = [{ src: "root", dst: "a", rel: "derived_from" }, { src: "root", dst: "b", rel: "derived_from" }, { src: "a", dst: "shared", rel: "yields" }, { src: "b", dst: "shared", rel: "yields" }, { src: "shared", dst: "v1", rel: "derived_from" }, { src: "shared", dst: "v2", rel: "derived_from" }]
describe("exploration lifecycle presentation", () => {
  it.each(["done", "failed", "timeout", "stopped", "interrupted", "ended"])("closes every branch for %s without proving a goal", state => {
    const graph = withExplorationLifecycle(nodes, edges, "1", "审计", { state })
    expect(graph.nodes.at(-1)?.type).toBe("end")
    expect(graph.edges.filter(e => e.rel === "concludes").map(e => e.src).sort()).toEqual(["v1", "v2"])
    expect(graph.edges.filter(e => e.rel === "proves")).toEqual([])
    expect(graph.edges.filter(e => e.src === "goal").map(e => e.dst).sort()).toEqual(["a", "b"])
    const view = prepareExplorationGraph(graph.nodes, graph.edges), layout = computeLayout(view.viewNodes, view.viewEdges)
    expect(["root", "goal", "a", "shared", "v1", "task-end:1"].map(id => layout.get(id)!.x)).toEqual([0, 380, 760, 1140, 1520, 1900])
    expect(view.viewEdges.filter(e => e.dst === "shared")).toHaveLength(2)
    expect(view.viewEdges.filter(e => e.src === "shared")).toHaveLength(2)
  })
  it.each(["pending", "running", "paused"])("does not mark %s as finished", state => {
    const graph = withExplorationLifecycle(nodes, edges, "1", "审计", { state })
    expect(graph.nodes.at(-1)?.state).toBe(state)
    expect(graph.edges.some(e => e.rel === "concludes")).toBe(false)
  })
  it("closes feedback cycles and keeps proof and input data intact", () => {
    const cyclic: Edge[] = [...edges, { src: "v1", dst: "a", rel: "derived_from" }, { src: "v2", dst: "goal", rel: "proves" }]
    const original = JSON.stringify([nodes, cyclic])
    const graph = withExplorationLifecycle(nodes, cyclic, "1", "审计", { state: "ended" })
    expect(graph.edges.filter(e => e.rel === "concludes").map(e => e.src)).toEqual(["v2"])
    expect(graph.edges).toContainEqual(cyclic.at(-1))
    expect(JSON.stringify([nodes, cyclic])).toBe(original)
    const closedCycle = withExplorationLifecycle(nodes.slice(0, -1), cyclic.filter(e => e.src !== "v2" && e.dst !== "v2"), "1", "审计", { state: "failed" })
    expect(closedCycle.edges.filter(e => e.rel === "concludes").map(e => e.src).sort()).toEqual(["a", "shared", "v1"])
  })
})
