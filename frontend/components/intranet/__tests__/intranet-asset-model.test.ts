import { expect, it } from "vitest"
import { buildCoverageTree, coverageTreeRows, initialCoverageTreeState } from "@/components/shared/asset-coverage/coverage-tree-model"
import { coverageVisible } from "@/components/shared/asset-coverage/coverage-graph-layout"
import type { IntranetGraph } from "@/types/intranet.types"
import { intranetServiceRows, toIntranetCoverage } from "../intranet-asset-model"

const nodes: IntranetGraph["nodes"] = [
  { id: "org", kind: "organization", label: "研发" },
  { id: "project", kind: "project", label: "办公室" },
  { id: "network", kind: "range", label: "192.0.2.0/24" },
  { id: "server", kind: "host", label: "192.0.2.12", details: { hostname: "fileserver", lastSeenAt: "2026-11-20T00:00:00Z" } },
  { id: "https", kind: "service", label: "443/tcp https", details: { ip: "192.0.2.12", port: 443, observationId: "source-observation" } },
  { id: "legacy", kind: "service", label: "8080/tcp  ", details: { ip: "192.0.2.12", port: 8080, observationId: "" } },
]
const edges = [
  ["org", "project"], ["project", "network"], ["network", "server"], ["server", "https"], ["server", "legacy"],
].map(([source, target]) => ({ id: `${source}:${target}`, source, target, kind: "membership", label: "" }))

it("shows only observed assets as tested and retains their actual organization hierarchy", () => {
  const graph = toIntranetCoverage(nodes, edges, true)
  expect(graph.truncated).toBe(true)
  expect(graph.nodes.filter(node => node.tested).map(node => node.key)).toEqual(["server", "https"])
  const index = buildCoverageTree(graph)
  const state = initialCoverageTreeState(index, ["company", "project", "subnet"])
  const tree = coverageTreeRows(index, state, "", false)
  expect(tree.rows.map(row => row.type === "asset" ? [row.node.key, row.depth] : row.type)).toEqual([
    ["org", 0], ["project", 1], ["network", 2], ["server", 3],
  ])
  const search = coverageTreeRows(index, state, "443", false)
  expect(search.matches).toBe(1)
  expect(search.rows.at(-1)).toMatchObject({ node: { key: "https", tested: true }, depth: 4 })
  expect(coverageTreeRows(index, state, "fileserver", false).matches).toBe(1)
})

it("keeps the host visible when its service branch is folded", () => {
  const graph = toIntranetCoverage(nodes, edges, false)
  const compact = { pageSize: 6, showCollapsedGroups: false }
  const collapsed = coverageVisible(graph, new Map(), new Set(["server"]), compact)
  expect(collapsed.nodes.map(node => node.key)).toEqual(["org", "project", "network", "server"])
  expect(collapsed.folds).toHaveLength(0)
  const expanded = coverageVisible(graph, new Map(), new Set(), compact)
  expect(expanded.edges).toContainEqual({ src: "https", dst: "server" })
})

it("lists observed service types in port order and leaves unrecognized types blank", () => {
  const serviceNodes = [
    { id: "mysql", kind: "service", label: "3306/tcp mysql", details: { port: 3306 } },
    { id: "unidentified", kind: "service", label: "443/tcp ", details: { port: 443 } },
    { id: "web", kind: "service", label: "80/tcp http", details: { port: 80 } },
  ]
  const graph = toIntranetCoverage(serviceNodes, [], false)
  expect(intranetServiceRows(graph.nodes)).toEqual([
    { key: "web", port: 80, protocol: "tcp", name: "http" },
    { key: "unidentified", port: 443, protocol: "tcp", name: "" },
    { key: "mysql", port: 3306, protocol: "tcp", name: "mysql" },
  ])
})
