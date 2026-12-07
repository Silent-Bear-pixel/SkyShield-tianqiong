import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { describe, expect, it, vi } from "vitest"
import { CodeAuditExploration } from "./code-audit-exploration"
import type { Edge, TaskNode } from "@/types/artex-ai.types"

const fixture = vi.hoisted(() => ({ get: vi.fn(), graph: vi.fn() }))
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => ({ data: { user: { id: 1 } } }) }))
vi.mock("@/services/ai-task.service", () => ({ AITaskService: fixture }))
vi.mock("@/components/ai/artex/exploration-graph", () => ({ ExplorationGraph: ({ nodes, edges }: { nodes: TaskNode[]; edges: Edge[] }) => <div data-testid="graph" data-nodes={JSON.stringify(nodes.map(n => n.id))} data-edges={JSON.stringify(edges)} /> }))

describe("workbench complete exploration graph", () => {
  it("keeps every loaded branch above the former 20-node cutoff and during updates", async () => {
    const nodes = Array.from({ length: 26 }, (_, i) => ({ id: String(i + 1), kind: i < 4 ? "intent" : i < 17 ? "fact" : "finding", state: "confirmed", priority: 0, payload: { summary: `node ${i}` } }))
    const edges = [{ source: "1", target: "5", relation: "yields" }, { source: "2", target: "5", relation: "yields" }, { source: "5", target: "18", relation: "derived_from" }, { source: "5", target: "19", relation: "derived_from" }, { source: "6", target: "18", relation: "derived_from" }]
    fixture.get.mockResolvedValue({ workbenchKind: "code_audit", goal: "audit" })
    fixture.graph.mockResolvedValue({ nodes, edges })
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const rendered = render(<QueryClientProvider client={client}><CodeAuditExploration taskId="11" /></QueryClientProvider>)
    const graph = await screen.findByTestId("graph")
    expect(JSON.parse(graph.getAttribute("data-nodes")!)).toHaveLength(28)
    expect(JSON.parse(graph.getAttribute("data-edges")!)).toHaveLength(5)
    expect(screen.queryByRole("combobox", { name: "查看探索链路" })).not.toBeInTheDocument()
    fixture.graph.mockResolvedValue({ nodes: [...nodes, { ...nodes[25], id: "27" }], edges: [...edges, { source: "5", target: "27", relation: "derived_from" }] })
    await client.invalidateQueries()
    await waitFor(() => expect(JSON.parse(graph.getAttribute("data-nodes")!)).toHaveLength(29))
    expect(JSON.parse(graph.getAttribute("data-edges")!)).toHaveLength(6)
    rendered.unmount()
    client.clear()
  })
})
