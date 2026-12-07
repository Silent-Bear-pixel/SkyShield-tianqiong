import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import ChatPage from "@/components/ai/artex/chat-page"
import { CodeAuditChat } from "./code-audit-chat"

const fixture = vi.hoisted(() => {
  const backend = () => ({
    agents: vi.fn(), chatLLMProfiles: vi.fn(), conversations: vi.fn(),
    createConversation: vi.fn(), sendConversationMessage: vi.fn(),
    conversationHistory: vi.fn(), conversationMessages: vi.fn(),
    conversationMsgDetail: vi.fn(), mainSessions: vi.fn(), stopConversation: vi.fn(),
  })
  return { asm: backend(), code: backend(), network: backend() }
})
vi.mock("./code-audit-exploration", () => ({ CodeAuditExploration: ({ taskId }: { taskId: string }) => <div data-testid="audit-graph">探索任务 {taskId}</div> }))
vi.mock("@/services/artex-ai.service", () => ({ api: fixture.asm }))
vi.mock("@/services/intranet-chat.service", () => ({ intranetChatAPI: fixture.network }))
vi.mock("@/services/firmware-chat.service", () => ({ firmwareChatAPI: { conversations: async () => [] } }))
vi.mock("@/hooks/use-intranet", () => ({ useIntranetProjects: () => ({ data: { projects: [{ id: "network-project", displayName: "研发内网", organizationName: "测试组织" }], totalSize: 1 } }), useIntranetProject: () => ({ data: { id: "network-project", displayName: "研发内网", organizationName: "测试组织" } }) }))
vi.mock("@/services/code-audit-chat.service", () => ({ codeAuditChatAPI: fixture.code }))
vi.mock("@/hooks/use-workbench", () => ({
  useWorkbenchProjects: () => ({ data: { projects: [{ id: "project", name: "订单服务", organizationName: "测试组织" }], totalSize: 1 } }),
  useWorkbenchRevisions: () => ({ data: { revisions: [{ id: "revision", displayName: "source.zip", sha256: "a".repeat(64) }], totalSize: 1 } }),
}))
vi.mock("@/hooks/artex/use-side-questions", () => ({ useSideQuestions: () => ({ handleCommand: () => false }) }))
vi.mock("@/components/ai/artex/side-question-workspace", () => ({ SideQuestionButton: () => null, SideQuestionWorkspace: ({ children }: { children: React.ReactNode }) => children }))
vi.mock("@/components/ai/artex/approval-execution-focus", () => ({ ApprovalExecutionFocus: () => null, useApprovalFocus: () => ({ state: null }), useApprovalHistory: () => ({ ready: true }) }))
vi.mock("@/components/ai/artex/transcript", () => ({ Transcript: ({ activity }: { activity: { summary: string }[] }) => <div>{activity.map(item => item.summary).join("\n")}</div> }))

const conversation = { id: "42", title: "授权检查", agent_key: "mainagent", created_at: "2026-11-19T00:00:00Z", updated_at: "2026-11-19T00:00:00Z" }

describe("shared workbench chat UI", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    window.history.replaceState(null, "", "/ai/chat/")
    for (const backend of [fixture.asm, fixture.code, fixture.network]) {
      backend.agents.mockResolvedValue([{ id: "mainagent", key: "mainagent", name: "MainAgent", builtin: true, enabled: true, role: "assistant" }, { id: "code_audit", key: "code_audit", name: "代码审计", builtin: true, enabled: true, role: "assistant" }])
      backend.agents.mockResolvedValue([{ id: "mainagent", key: "mainagent", name: "MainAgent", builtin: true, enabled: true, role: "assistant" }, { id: "code_audit", key: "code_audit", name: "代码审计", builtin: true, enabled: true, role: "assistant" }, { id: "internal_pentest", key: "internal_pentest", name: "内网渗透", builtin: true, enabled: true, role: "assistant" }])
      backend.chatLLMProfiles.mockResolvedValue([])
      backend.conversations.mockResolvedValue([])
      backend.conversationHistory.mockResolvedValue({ items: [], cursor: 0, running: false, hasMore: false })
      backend.conversationMessages.mockResolvedValue({ items: [], cursor: 0, running: false })
      backend.mainSessions.mockResolvedValue({ sessions: [{ seq: 0 }], current: 0 })
      backend.createConversation.mockResolvedValue(conversation)
      backend.sendConversationMessage.mockResolvedValue(undefined)
    }
  })

  it("uses the same full-height shell, rail, composer and model controls in both workbenches", async () => {
    const asm = render(<ChatPage />)
    await screen.findByText("暂无对话")
    const shell = asm.container.querySelector('[data-chat-workspace="unified"]')!
    const layout = [shell.className, shell.firstElementChild!.className, shell.firstElementChild!.firstElementChild!.className]
    expect(screen.getByRole("button", { name: "发送消息" })).toBeVisible()
    expect(screen.getByRole("button", { name: "更换" })).toBeVisible()
    asm.unmount()
    const code = render(<CodeAuditChat />)
    await screen.findByText("开始和「代码审计」对话")
    const codeShell = code.container.querySelector('[data-chat-workspace="unified"]')!
    expect([codeShell.className, codeShell.firstElementChild!.className, codeShell.firstElementChild!.firstElementChild!.className]).toEqual(layout)
    expect(screen.getByRole("combobox", { name: "按 Agent 筛选对话" })).toBeVisible()
    expect(screen.getByRole("button", { name: "发送消息" })).toBeVisible()
    expect(screen.getByRole("button", { name: "更换" })).toBeVisible()
    expect(screen.queryByRole("heading", { name: "代码审计 · AI 对话" })).not.toBeInTheDocument()
  })

  it("selects the code audit Agent inside the normal AI workbench", async () => {
    render(<ChatPage />)
    await screen.findByRole("combobox", { name: "对话 Agent" })
    expect(screen.queryByRole("combobox", { name: "源码项目" })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("combobox", { name: "对话 Agent" }))
    const option = await screen.findByRole("option", { name: "代码审计" })
    fireEvent.pointerDown(option, { pointerType: "mouse" })
    fireEvent.pointerUp(option, { pointerType: "mouse" })
    fireEvent.click(option)
    expect(await screen.findByRole("combobox", { name: "源码项目" })).toBeVisible()
    expect(screen.getByRole("combobox", { name: "源码版本" })).toBeDisabled()
    expect(fixture.code.createConversation).not.toHaveBeenCalled()
  })

  it("shows ordinary conversations and code audit contexts in the same rail", async () => {
    fixture.asm.conversations.mockResolvedValue([{ ...conversation, id: "11111111-1111-4111-8111-111111111111", title: "普通 AI 会话" }])
    fixture.code.conversations.mockResolvedValue([conversation])
    render(<ChatPage />)
    await screen.findByText("普通 AI 会话")
    expect(screen.getByText("授权检查")).toBeVisible()
    expect(screen.getByRole("button", { name: "管理对话「普通 AI 会话」" })).toBeVisible()
    fireEvent.click(screen.getByText("授权检查"))
    expect(await screen.findByRole("link", { name: "工具执行" })).toHaveAttribute("href", "/ai/tool-executions?source=code_audit")
  })

  it("binds source in the shared draft and creates a conversation only on its first send", async () => {
    fixture.code.createConversation.mockImplementation(async () => {
      fixture.code.conversations.mockResolvedValue([conversation])
      return conversation
    })
    render(<CodeAuditChat />)
    await screen.findByText("开始和「代码审计」对话")
    expect(fixture.code.createConversation).not.toHaveBeenCalled()
    expect(screen.getByRole("button", { name: "发送消息" })).toBeDisabled()
    fireEvent.click(screen.getByRole("combobox", { name: "源码项目" }))
    fireEvent.click(await screen.findByRole("option", { name: "订单服务 · 测试组织" }))
    fireEvent.click(screen.getByRole("combobox", { name: "源码版本" }))
    fireEvent.click(await screen.findByRole("option", { name: /source.zip/ }))
    fireEvent.change(screen.getByRole("textbox", { name: "消息" }), { target: { value: "检查认证授权" } })
    fireEvent.click(screen.getByRole("button", { name: "发送消息" }))
    await waitFor(() => expect(fixture.code.createConversation).toHaveBeenCalledWith("mainagent", "检查认证授权", null, { projectId: "project", revisionId: "revision", requestId: expect.any(String) }))
    expect(fixture.code.sendConversationMessage).toHaveBeenCalledWith("42", "检查认证授权", undefined)
    await screen.findByRole("link", { name: "AI 任务" })
    expect(window.location.search).toBe("?c=42")
    expect(fixture.asm.createConversation).not.toHaveBeenCalled()
    expect(fixture.asm.sendConversationMessage).not.toHaveBeenCalled()
  })

  it("opens existing messages in the shared transcript and restores the selected task URL", async () => {
    window.history.replaceState(null, "", "/ai/chat/?c=42")
    fixture.code.conversations.mockResolvedValue([conversation])
    fixture.code.mainSessions.mockResolvedValue({ sessions: [{ seq: 2 }, { seq: 0 }], current: 2 })
    fixture.code.conversationHistory.mockResolvedValue({ items: [{ seq: 10, kind: "result", worker: "mainagent", summary: "发现缺少组织权限检查" }], cursor: 10, running: false, hasMore: false })
    render(<CodeAuditChat />)
    await screen.findByText("发现缺少组织权限检查")
    expect(fixture.code.conversationHistory).toHaveBeenCalledWith("42:2", 0, 200)
    expect(screen.getByRole("link", { name: "AI 任务" })).toHaveAttribute("href", "/code-audit/tasks/42")
    expect(screen.getByRole("combobox", { name: "主对话分段" })).toBeVisible()
    expect(fixture.asm.conversationHistory).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("button", { name: "探索链路图" }))
    expect(await screen.findByTestId("audit-graph")).toHaveTextContent("探索任务 42")
  })

  it("rejects a task URL absent from the code audit scope without rendering a foreign transcript", async () => {
    window.history.replaceState(null, "", "/ai/chat/?c=99")
    render(<CodeAuditChat />)
    await screen.findByText("对话不存在或已被删除。")
    expect(fixture.code.conversationHistory).not.toHaveBeenCalled()
    expect(fixture.asm.conversationHistory).not.toHaveBeenCalled()
  })
  it("uses the shared chat for a project-bound intranet Agent and preserves task IDs", async () => {
    const network = { ...conversation, id: "intranet:58", agent_key: "internal_pentest", title: "内网评估" }
    window.history.replaceState(null, "", "/ai/chat/?agent=internal_pentest&projectId=network-project")
    fixture.network.createConversation.mockImplementation(async () => { fixture.network.conversations.mockResolvedValue([network]); return network })
    render(<ChatPage />)
    await screen.findByText("开始和「内网渗透」对话")
    expect(screen.getByRole("combobox", { name: "内网项目" })).toBeVisible()
    expect(screen.queryByRole("combobox", { name: "源码版本" })).not.toBeInTheDocument()
    fireEvent.change(screen.getByRole("textbox", { name: "消息" }), { target: { value: "完成内网测绘并分析域权限" } })
    fireEvent.click(screen.getByRole("button", { name: "发送消息" }))
    await waitFor(() => expect(fixture.network.createConversation).toHaveBeenCalledWith("internal_pentest", "完成内网测绘并分析域权限", null, { projectId: "network-project", revisionId: "", requestId: expect.any(String) }))
    expect(fixture.network.sendConversationMessage).toHaveBeenCalledWith("intranet:58", "完成内网测绘并分析域权限", undefined)
    expect(await screen.findByRole("link", { name: "AI 任务" })).toHaveAttribute("href", "/internal-pentest/tasks/58")
    fireEvent.click(screen.getByRole("button", { name: "探索链路图" }))
    expect(await screen.findByTestId("audit-graph")).toHaveTextContent("探索任务 58")
    expect(fixture.code.sendConversationMessage).not.toHaveBeenCalled()
  })

  it("restores an intranet task conversation from a report deep link", async () => {
    const network = { ...conversation, id: "intranet:58", agent_key: "internal_pentest", title: "域权限评估" }
    fixture.network.conversations.mockResolvedValue([network])
    window.history.replaceState(null, "", "/ai/chat/?c=intranet:58")
    render(<ChatPage />)
    expect(await screen.findByRole("link", { name: "AI 任务" })).toHaveAttribute("href", "/internal-pentest/tasks/58")
    await waitFor(() => expect(fixture.network.conversationHistory).toHaveBeenCalledWith("intranet:58:0", 0, 200))
    expect(fixture.code.conversationHistory).not.toHaveBeenCalled()
    expect(fixture.asm.conversationHistory).not.toHaveBeenCalled()
  })

})
