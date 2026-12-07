import { beforeEach, describe, expect, it, vi } from "vitest"
import { codeAuditChatAPI } from "../code-audit-chat.service"

const fixture = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), remove: vi.fn(), list: vi.fn(), task: vi.fn(), createRun: vi.fn(), metadata: vi.fn(), models: vi.fn(), detail: vi.fn() }))
vi.mock("@/lib/api-client", () => ({ api: { get: fixture.get, post: fixture.post, delete: fixture.remove }, getErrorMessage: (error: Error) => error.message }))
vi.mock("../artex-ai.service", () => ({ api: { activityDetail: fixture.detail, chatLLMProfiles: vi.fn() } }))
vi.mock("../ai-task.service", () => ({ AITaskService: { list: fixture.list, get: fixture.task, updateMetadata: fixture.metadata, setModels: fixture.models } }))
vi.mock("../workbench.service", () => ({ WorkbenchService: { createRun: fixture.createRun } }))

const task = { id: "42", workbenchKind: "code_audit", displayName: "订单服务", llmProfileIds: ["8", "9"], activeLlmProfileId: "8", createdAt: "2026-11-19T00:00:00Z", updatedAt: "2026-11-19T00:00:00Z" }
const source = { projectId: "project", revisionId: "revision", requestId: "request" }

describe("code audit shared chat transport", () => {
  beforeEach(() => {
    vi.resetAllMocks()
    fixture.get.mockResolvedValue({ data: {} })
    fixture.task.mockResolvedValue(task)
    fixture.createRun.mockResolvedValue({ taskId: "42" })
    fixture.post.mockResolvedValue({ data: {} })
  })
  it("loads visible code audit conversations across all pages", async () => {
    const row = { id: "42", name: "workbenchConversations/42", displayName: "订单服务", llmProfileId: "8", pinnedAt: null, running: false, createdAt: task.createdAt, updatedAt: task.updatedAt }
    fixture.get.mockResolvedValueOnce({ data: { conversations: [row], nextBefore: "41" } }).mockResolvedValueOnce({ data: { conversations: [{ ...row, id: "40", name: "workbenchConversations/40" }], nextBefore: "" } })
    const conversations = await codeAuditChatAPI.conversations()
    expect(conversations.map(item => item.id)).toEqual(["42", "40"])
    expect(conversations[0].title).toBe("订单服务")
    expect(fixture.get.mock.calls).toEqual([["/workbenchConversations", { params: {} }], ["/workbenchConversations", { params: { before: "41" } }]])
    expect(fixture.list).not.toHaveBeenCalled()
  })
  it("creates an immutable-source draft with the chosen model and stable replay id", async () => {
    await expect(codeAuditChatAPI.createConversation("mainagent", "检查授权", "8", source)).resolves.toMatchObject({ id: "42", agent_key: "mainagent" })
    expect(fixture.createRun).toHaveBeenCalledWith("project", expect.objectContaining({ conversation: true, maxTurns: 0, timeoutSeconds: 0, revisionId: "revision", requestId: "request", goal: "检查授权", llmProfileIds: ["8"] }))
    expect(fixture.post).not.toHaveBeenCalled()
    await expect(codeAuditChatAPI.createConversation("mainagent", "无源码")).rejects.toThrow("选择源码")
  })
  it("drains missed transcript pages after a run completes before advancing the cursor", async () => {
    fixture.get.mockImplementation(async (path: string, config?: { params?: { before?: number } }) => {
      if (path.startsWith("/workbenchConversations/")) return { data: {} }
      if (path.endsWith("/mainChat")) return { data: { running: false } }
      expect(path).toBe("/aiTasks/42/mainSessions/7/activities")
      const end = config?.params?.before ? config.params.before - 1 : 450
      const start = Math.max(1, end - 99)
      return { data: { activities: Array.from({ length: end - start + 1 }, (_, index) => ({ seq: start + index, kind: "text", worker: "mainagent", summary: "fixture" })), nextBefore: start > 1 ? String(start) : "" } }
    })
    const page = await codeAuditChatAPI.conversationMessages("42:7", 200)
    expect(page.items.map(item => item.seq)).toEqual(Array.from({ length: 250 }, (_, index) => 201 + index))
    expect(page).toMatchObject({ cursor: 450, running: false, hasMore: false })
  })
  it("sends, stops and fetches tool details using the task's selected transcript", async () => {
    fixture.detail.mockResolvedValue({ detail: "source_read result" })
    await codeAuditChatAPI.sendConversationMessage("42:7", "审计授权")
    expect(fixture.post).toHaveBeenLastCalledWith("/aiTasks/42/mainChat", { message: "审计授权", segment: 7 })
    await codeAuditChatAPI.stopConversation("42:7")
    expect(fixture.post).toHaveBeenLastCalledWith("/aiTasks/42/mainChat/stop", {})
    expect(await codeAuditChatAPI.conversationMsgDetail("42:7", 123)).toBe("source_read result")
    expect(fixture.detail).toHaveBeenCalledWith(123, "42")
    await codeAuditChatAPI.updateConversationProfile("42", "9")
    expect(fixture.models).toHaveBeenCalledWith("42", ["9", "8"], "9")
  })
  it("rejects another workbench before any transcript read or mutation", async () => {
    fixture.task.mockResolvedValue({ ...task, workbenchKind: "asm" })
    await expect(codeAuditChatAPI.conversationHistory("42:0")).rejects.toThrow("不属于代码审计")
    await expect(codeAuditChatAPI.sendConversationMessage("42:0", "wrong scope")).rejects.toThrow("不属于代码审计")
    expect(fixture.get).toHaveBeenCalledWith("/workbenchConversations/42")
    expect(fixture.get.mock.calls.every(([path]) => path === "/workbenchConversations/42")).toBe(true)
    expect(fixture.post).not.toHaveBeenCalled()
  })
  it("deletes only the conversation resource and reports partial batch results", async () => {
    fixture.remove.mockResolvedValue({ data: {} })
    expect(await codeAuditChatAPI.deleteConversation!("42")).toEqual({ items: [{ id: "42", ok: true }] })
    expect(fixture.remove).toHaveBeenCalledWith("/workbenchConversations/42", { params: { deleteVulnerabilities: false } })
    expect(fixture.task).not.toHaveBeenCalled()
    expect(fixture.post).not.toHaveBeenCalled()
    fixture.remove.mockImplementation(async (path: string) => { if (path.endsWith("/43")) throw new Error("没有权限"); return {} })
    expect(await codeAuditChatAPI.deleteConversations!(["42", "43", "42"])).toEqual({ items: [{ id: "42", ok: true }, { id: "43", ok: false, error: "没有权限" }] })
  })
  it("rejects a deleted conversation even while its task remains", async () => {
    fixture.get.mockRejectedValue(new Error("对话已删除"))
    await expect(codeAuditChatAPI.sendConversationMessage("42", "继续")).rejects.toThrow("对话已删除")
    expect(fixture.post).not.toHaveBeenCalled()
  })
})
