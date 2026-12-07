import type { Edge, TaskNode } from "@/types/artex-ai.types"

export interface ExplorationExecution { state: string; updatedAt?: string }

// These are explicitly labelled presentation relations. Scope is task
// membership; concludes is lifecycle aggregation, neither is a proof edge.
export function withExplorationLifecycle(nodes: TaskNode[], edges: Edge[], taskId: string, goal: string, execution: ExplorationExecution) {
  if (!nodes.length) return { nodes, edges }
  const result = [...nodes], links = [...edges]
  const local = nodes.filter(n => !n.inherited)
  const roots = local.filter(n => n.type === "begin" || n.type === "task" || n.type === "fact" && n.state === "origin")
  const goals = local.filter(n => n.type === "goal")
  const taskGoal = goals.find(n => { try { return JSON.parse(n.payload || "{}").text === goal } catch { return false } })
  if (taskGoal) {
    for (const root of roots) if (!links.some(e => e.src === root.id && e.dst === taskGoal.id)) links.push({ src: root.id, dst: taskGoal.id, rel: "scope" })
    for (const intent of local.filter(n => n.type === "intent")) {
      if (edges.some(e => e.dst === intent.id && roots.some(root => root.id === e.src)) && !edges.some(e => e.src === taskGoal.id && e.dst === intent.id)) links.push({ src: taskGoal.id, dst: intent.id, rel: "scope" })
    }
  }
  const closed = !["pending", "running", "paused"].includes(execution.state)
  const labels: Record<string, string> = { pending: "尚未开始探索", running: "探索进行中，等待结束", paused: "探索已暂停，等待继续或结束", ended: "本轮探索已结束", done: "任务执行已结束", failed: "探索因错误结束", timeout: "探索超时结束", stopped: "探索已停止", interrupted: "探索已中断" }
  const met = goals.filter(n => n.state === "met").length
  const end: TaskNode = { id: `task-end:${taskId}`, type: "end", state: execution.state, priority: 0, origin: "execution_status", ts: execution.updatedAt ?? local[0]?.ts, payload: JSON.stringify({ summary: `${labels[execution.state] ?? "探索已结束"}。${met ? `已登记达成 ${met} 个目标。` : "尚无目标达成记录。"}`, note: "结束仅表示执行状态，不代表目标达成或风险已验证。" }) }
  result.push(end)
  if (closed) {
    // Link the sinks of the exploration condensation graph. A feedback cycle
    // with no outgoing branch also terminates, rather than leaving a loose end.
    const members = local.filter(n => !["goal", "end", "begin", "task"].includes(n.type) && !(n.type === "fact" && n.state === "origin"))
    const ids = new Set(members.map(n => n.id))
    const forward = new Map(members.map(n => [n.id, edges.filter(e => e.src === n.id && ids.has(e.dst) && e.rel !== "covers").map(e => e.dst)]))
    const index = new Map<string, number>(), low = new Map<string, number>(), stack: string[] = [], onStack = new Set<string>(), groups: string[][] = []
    function visit(id: string) {
      index.set(id, index.size); low.set(id, index.get(id)!); stack.push(id); onStack.add(id)
      for (const next of forward.get(id) ?? []) {
        if (!index.has(next)) { visit(next); low.set(id, Math.min(low.get(id)!, low.get(next)!)) }
        else if (onStack.has(next)) low.set(id, Math.min(low.get(id)!, index.get(next)!))
      }
      if (low.get(id) === index.get(id)) {
        const group: string[] = []
        let next: string
        do { next = stack.pop()!; onStack.delete(next); group.push(next) } while (next !== id)
        groups.push(group)
      }
    }
    for (const n of members) if (!index.has(n.id)) visit(n.id)
    const sinks = groups.filter(g => g.every(id => (forward.get(id) ?? []).every(dst => g.includes(dst)))).flat()
    for (const id of sinks.length ? sinks : (taskGoal ? [taskGoal.id] : roots.map(n => n.id))) links.push({ src: id, dst: end.id, rel: "concludes" })
  }
  return { nodes: result, edges: links }
}
