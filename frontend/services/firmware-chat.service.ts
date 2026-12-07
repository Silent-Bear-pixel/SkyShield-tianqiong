import { api, getErrorMessage } from "@/lib/api-client"
import { mergeActivities } from "@/lib/artex/activity-merge"
import { api as artex } from "./artex-ai.service"
import { AITaskService } from "./ai-task.service"
import { FirmwareService } from "./firmware.service"
import type { AITask } from "@/types/ai-task.types"
import type { Conversation } from "@/types/artex-ai.types"
import type { ChatWorkspaceAPI, MainChatTranscript } from "@/types/chat-workspace.types"

const base = (id: string) => `/aiTasks/${encodeURIComponent(id)}`
const transcript = (id: string) => {
  const match = /^firmware:([1-9]\d*)(?::(\d+))?$/.exec(id)
  if (!match) throw new Error("无效的固件安全分析对话")
  const [, task, segment = "0"] = match
  return { task, segment: Number(segment), path: `${base(task)}/mainSessions/${segment}` }
}
const conversation = (task: AITask): Conversation => ({
  id: `firmware:${task.id}`,
  title: task.displayName,
  agent_key: "firmware_audit",
  llm_profile_id: task.activeLlmProfileId ?? undefined,
  pinned: task.pinned,
  pinned_at: task.pinnedAt,
  created_at: task.createdAt,
  updated_at: task.updatedAt,
})
type FirmwareConversationDTO = {
  id: string
  projectId?: string
  runId?: string
  name: string
  displayName: string
  llmProfileId: string | null
  pinnedAt: string | null
  running: boolean
  createdAt: string
  updatedAt: string
}
function firmwareConversation(row: FirmwareConversationDTO): Conversation {
  if (row.name !== `firmwareConversations/${row.id}` || !/^[1-9]\d*$/.test(row.id)) throw new Error("无效的固件安全分析对话资源")
  return { id: `firmware:${row.id}`, firmware_project_id: row.projectId, firmware_run_id: row.runId, title: row.displayName, agent_key: "firmware_audit", llm_profile_id: row.llmProfileId ?? undefined, pinned: Boolean(row.pinnedAt), pinned_at: row.pinnedAt, running: row.running, created_at: row.createdAt, updated_at: row.updatedAt }
}
const conversationPath = (id: string) => `/firmwareConversations/${transcript(id).task}`
async function firmwareTask(id: string) {
  // Conversation deletion preserves project evidence and assessment reports.
  await api.get(conversationPath(id))
  const task = await AITaskService.get(transcript(id).task)
  if (task.workbenchKind !== "firmware_audit") throw new Error("此对话不属于固件安全分析工作台")
  return task
}
async function page(id: string, before = 0) {
  const scope = transcript(id)
  const [messages, status] = await Promise.all([
    api.get<MainChatTranscript>(`${scope.path}/activities`, { params: before ? { before } : {} }),
    api.get<{ running: boolean }>(`${base(scope.task)}/mainChat`),
  ])
  return {
    items: messages.data.activities,
    cursor: messages.data.activities.at(-1)?.seq ?? 0,
    hasMore: Boolean(messages.data.nextBefore),
    running: status.data.running,
  }
}

const operations: ChatWorkspaceAPI = {
  agents: async () => (await artex.agents()).filter(agent => agent.key === "firmware_audit"),
  chatLLMProfiles: () => artex.chatLLMProfiles(),
  conversations: async () => {
    const conversations: Conversation[] = []
    const visited = new Set<string>()
    let before = ""
    do {
      const { data: result } = await api.get<{ conversations: FirmwareConversationDTO[]; nextBefore: string }>("/firmwareConversations", { params: before ? { before } : {} })
      conversations.push(...result.conversations.map(firmwareConversation))
      before = result.nextBefore
      if (before && visited.has(before)) throw new Error("固件安全分析对话分页游标重复")
      visited.add(before)
    } while (before)
    return conversations
  },
  createConversation: async (agent, title = "", profile, source) => {
    if (agent !== "firmware_audit" || !source?.projectId || !source.requestId || !source.revisionId) throw new Error("请先选择固件项目")
    const run = await FirmwareService.createRun(source.projectId, { conversation: true, imageId: source.revisionId, requestId: source.requestId, goal: Array.from(title.trim()).slice(0, 4000).join("") || "完成固件静态安全与合规分析，逐项记录检查结论与证据并生成安全测试报告。", llmProfileIds: profile ? [profile] : [] })
    return { ...conversation(await firmwareTask(`firmware:${run.taskId}`)), firmware_project_id: run.projectId, firmware_run_id: run.id }
  },
  renameConversation: async (id, title) => { await firmwareTask(id); return AITaskService.updateMetadata(transcript(id).task, { displayName: title }) },
  pinConversation: async (id, pinned) => { await firmwareTask(id); return AITaskService.updateMetadata(transcript(id).task, { pinned }) },
  updateConversationProfile: async (id, profile) => {
    const task = await firmwareTask(id)
    const profiles = profile ? [profile, ...task.llmProfileIds.filter(item => item !== profile)] : []
    return AITaskService.setModels(task.id, profiles, profile)
  },
  mainSessions: async id => {
    await firmwareTask(id)
    return (await api.get<{ sessions: { seq: number; createdAt: string | null }[]; current: number }>(`${base(transcript(id).task)}/mainSessions`)).data
  },
  conversationHistory: async (id, before = 0) => { await firmwareTask(id); return page(id, before) },
  conversationMessages: async (id, since = 0) => {
    await firmwareTask(id)
    const latest = await page(id)
    let items = latest.items
    let previous = latest
    // The existing task transcript pages backwards. Drain any missed pages
    // before advancing the shared chat's cursor, including a completed run.
    while (previous.hasMore && previous.items.length && previous.items[0].seq > since) {
      const before = previous.items[0].seq
      previous = await page(id, before)
      if (previous.items.some(item => item.seq >= before)) throw new Error("固件安全分析消息分页未前进")
      items = mergeActivities(previous.items, items)
    }
    return { items: items.filter(item => item.seq > since), cursor: Math.max(since, latest.cursor), running: latest.running, hasMore: false }
  },
  conversationMsgDetail: async (id, seq) => { await firmwareTask(id); return (await artex.activityDetail(seq, transcript(id).task)).detail },
  sendConversationMessage: async (id, message, attachments) => {
    await firmwareTask(id)
    if (attachments?.length) throw new Error("请在固件项目中上传镜像，再选择该镜像发起分析")
    const scope = transcript(id)
    return (await api.post(`${base(scope.task)}/mainChat`, { message, segment: scope.segment })).data
  },
  stopConversation: async id => { await firmwareTask(id); return (await api.post(`${base(transcript(id).task)}/mainChat/stop`, {})).data },
  deleteConversation: async (id, deleteVulnerabilities = false) => {
    const result = await api.delete<{ items?: { cleanupPending?: boolean }[] }>(conversationPath(id), { params: { deleteVulnerabilities } })
    return { items: [{ id, ok: true, ...(result?.data?.items?.[0]?.cleanupPending ? { cleanupPending: true } : {}) }] }
  },
  deleteConversations: async (ids, deleteVulnerabilities = false) => {
    const items: { id: string; ok: boolean; error?: string; cleanupPending?: boolean }[] = []
    for (const id of [...new Set(ids)]) {
      try {
        const result = await api.delete<{ items?: { cleanupPending?: boolean }[] }>(conversationPath(id), { params: { deleteVulnerabilities } })
        items.push({ id, ok: true, ...(result?.data?.items?.[0]?.cleanupPending ? { cleanupPending: true } : {}) })
      } catch (error) {
        items.push({ id, ok: false, error: getErrorMessage(error) })
      }
    }
    return { items }
  },
}

export const firmwareChatAPI = Object.fromEntries(Object.entries(operations).map(([key, operation]) => [key, async (...args: unknown[]) => {
  try { return await Reflect.apply(operation, undefined, args) }
  catch (error) { throw new Error(getErrorMessage(error)) }
}])) as unknown as ChatWorkspaceAPI
