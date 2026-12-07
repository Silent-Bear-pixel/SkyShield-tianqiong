"use client"

import { useMemo, useState } from "react"
import { ReactFlow, Background, Controls, MiniMap, MarkerType, Position, type Node, type Edge } from "@xyflow/react"
import "@xyflow/react/dist/style.css"
import { RefreshCw, X } from "lucide-react"
import { useTheme } from "next-themes"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { AppErrorState } from "@/components/shared/feedback/app-error-state"
import { SearchInput } from "@/components/shared/search-input"
import { useIntranetGraph } from "@/hooks/use-intranet"
import { normalizeError } from "@/lib/errors/normalize-error"
import type { IntranetGraph } from "@/types/intranet.types"

const kindLabels: Record<string, string> = { User: "用户", Group: "组", Computer: "计算机", Domain: "域", OU: "组织单元", GPO: "组策略", Container: "容器" }

export function BloodhoundGraph({ id }: { id: string }) {
  const query = useIntranetGraph(id, "directory")
  if (query.error) return <AppErrorState error={normalizeError(query.error)} onRetry={query.refetch} />
  if (!query.data) return <Skeleton className="h-[32rem] w-full" />
  return <DirectoryCanvas key={id} graph={query.data} refreshing={query.isFetching} onRefresh={() => void query.refetch()} />
}

function DirectoryCanvas({ graph, refreshing, onRefresh }: { graph: IntranetGraph; refreshing: boolean; onRefresh: () => void }) {
  const { resolvedTheme } = useTheme()
  const [search, setSearch] = useState("")
  const [selected, setSelected] = useState("")
  const picked = graph.nodes.find(node => node.id === selected)
  const { nodes, edges } = useMemo(() => {
    const kinds = [...new Set(graph.nodes.map(node => node.kind))].sort()
    const counts = new Map<string, number>()
    const needle = search.trim().toLocaleLowerCase()
    const connected = new Set([selected])
    for (const edge of graph.edges) {
      if (edge.source !== selected && edge.target !== selected) continue
      connected.add(edge.source)
      connected.add(edge.target)
    }
    const nodes: Node[] = graph.nodes.map(node => {
      const row = counts.get(node.kind) ?? 0
      counts.set(node.kind, row + 1)
      const match = !needle || `${node.label} ${node.kind} ${JSON.stringify(node.details ?? {})}`.toLocaleLowerCase().includes(needle)
      return {
        id: node.id,
        data: { label: <div className="space-y-1 text-left"><div className="text-[10px] text-muted-foreground">{kindLabels[node.kind] ?? node.kind}</div><div className="break-all text-xs font-medium">{node.label || node.id}</div></div> },
        position: { x: kinds.indexOf(node.kind) * 280, y: row * 110 },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        style: {
          width: 210,
          borderRadius: 8,
          color: "var(--foreground)",
          background: "var(--card)",
          border: `1px solid ${selected === node.id ? "var(--primary)" : "var(--border)"}`,
          opacity: match && (!selected || connected.has(node.id)) ? 1 : 0.25,
        },
      }
    })
    const edges: Edge[] = graph.edges.map(edge => ({
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.label || edge.kind,
      type: "smoothstep",
      markerEnd: { type: MarkerType.ArrowClosed },
      style: { stroke: "var(--muted-foreground)", opacity: selected && edge.source !== selected && edge.target !== selected ? 0.15 : 0.65 },
      labelStyle: { fill: "var(--foreground)", fontSize: 10 },
      labelBgStyle: { fill: "var(--background)" },
    }))
    return { nodes, edges }
  }, [graph.nodes, graph.edges, search, selected])

  return (
    <div className="space-y-3">
      {graph.truncated && <p role="status" className="text-xs text-muted-foreground">仅展示部分域对象与关系</p>}
      <div className="overflow-hidden rounded-lg border">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b p-3">
          <div className="w-full max-w-xs"><SearchInput aria-label="搜索域对象" placeholder="搜索域对象" value={search} disabled={!nodes.length} onChange={event => setSearch(event.target.value)} /></div>
          <div className="flex items-center gap-2">
            <span className="text-xs tabular-nums text-muted-foreground">{nodes.length} 个对象 · {edges.length} 条关系</span>
            <Button variant="outline" size="icon-sm" aria-label="刷新权限图" title="刷新权限图" disabled={refreshing} onClick={onRefresh}><RefreshCw /></Button>
          </div>
        </div>
        {!nodes.length ? <p className="p-10 text-center text-sm text-muted-foreground">暂无域数据</p> : (
          <div className={`grid ${picked ? "lg:grid-cols-[minmax(0,1fr)_280px]" : ""}`}>
            <div className="h-[36rem] min-w-0" role="region" aria-label="BloodHound 域权限图">
              <ReactFlow nodes={nodes} edges={edges} colorMode={resolvedTheme === "dark" ? "dark" : "light"} fitView minZoom={0.04} maxZoom={2} nodesDraggable={false} nodesConnectable={false} onNodeClick={(_, node) => setSelected(node.id)} onPaneClick={() => setSelected("")} proOptions={{ hideAttribution: true }}>
                <Background /><Controls showInteractive={false} /><MiniMap pannable zoomable />
              </ReactFlow>
            </div>
            {picked && <aside className="max-h-[36rem] space-y-3 overflow-auto border-t p-4 lg:border-l lg:border-t-0" aria-label="域对象详情">
              <div className="flex items-center justify-between gap-2">
                <Badge variant="outline">{kindLabels[picked.kind] ?? picked.kind}</Badge>
                <Button variant="ghost" size="icon-sm" aria-label="关闭详情" onClick={() => setSelected("")}><X /></Button>
              </div>
              <h3 className="break-all text-sm font-medium">{picked.label}</h3>
              <dl className="space-y-3">
                {Object.entries(picked.details ?? {}).map(([key, value]) => (
                  <div key={key}><dt className="text-xs text-muted-foreground">{key}</dt><dd className="mt-1 whitespace-pre-wrap break-all text-xs">{typeof value === "object" ? JSON.stringify(value, null, 2) : String(value)}</dd></div>
                ))}
              </dl>
            </aside>}
          </div>
        )}
      </div>
    </div>
  )
}
