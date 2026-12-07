import { api } from "@/lib/api-client"

export type AIDeletionResult = { id: string; ok: boolean; error?: string; cleanupPending?: boolean }
export type AIDeletionResponse = { items: AIDeletionResult[] }
export type AIRecordKind = "tool" | "task_tool" | "approval"
const routes: Record<AIRecordKind, string> = { tool: "/aiToolExecutionDeletions", task_tool: "/aiTaskToolExecutionDeletions", approval: "/aiApprovalDeletions" }
export const AIDeletionService = {
  task: async (id: string, deleteVulnerabilities: boolean) => (await api.delete<AIDeletionResponse>(`/aiTasks/${encodeURIComponent(id)}`, { params: { deleteVulnerabilities } })).data,
  records: async (kind: AIRecordKind, ids: string[]) => (await api.post<AIDeletionResponse>(routes[kind], { ids })).data,
}
