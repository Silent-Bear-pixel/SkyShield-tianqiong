import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import ChatPage from "../chat-page"

const fixtures = vi.hoisted(() => ({
  api: {
    agents: vi.fn(),
    chatLLMProfiles: vi.fn(),
    conversations: vi.fn(),
    deleteConversation: vi.fn(),
    deleteConversations: vi.fn(),
    renameConversation: vi.fn(),
    pinConversation: vi.fn(),
  },
  audit: { conversations: vi.fn(), deleteConversation: vi.fn(), deleteConversations: vi.fn() },
  toast: { error: vi.fn(), warning: vi.fn(), success: vi.fn(), info: vi.fn() },
}))
vi.mock("@/services/code-audit-chat.service", () => ({ codeAuditChatAPI: fixtures.audit }))
vi.mock("@/services/artex-ai.service", () => ({ api: fixtures.api }))
vi.mock("@/services/intranet-chat.service", () => ({ intranetChatAPI: { conversations: async () => [] } }))
vi.mock("@/services/firmware-chat.service", () => ({ firmwareChatAPI: { conversations: async () => [] } }))
vi.mock("sonner", () => ({ toast: fixtures.toast }))

const conversation = {
  id: "11111111-1111-4111-8111-111111111111",
  title: "删除测试对话",
  agent_key: "auto",
  pinned: false,
  running: false,
  created_at: "2026-11-04T00:00:00Z",
  updated_at: "2026-11-04T00:00:00Z",
}

async function openMenu() {
  fireEvent.click(await screen.findByRole("button", { name: "管理对话「删除测试对话」" }))
  return await screen.findByRole("menu")
}

describe("AI conversation actions", () => {
  beforeEach(() => {
    vi.resetAllMocks()
    fixtures.audit.conversations.mockResolvedValue([])
    localStorage.clear()
    window.history.replaceState(null, "", "/ai/chat/")
    fixtures.api.agents.mockResolvedValue([])
    fixtures.api.chatLLMProfiles.mockResolvedValue([])
    fixtures.api.conversations.mockResolvedValue([conversation])
    fixtures.api.renameConversation.mockResolvedValue(undefined)
    fixtures.api.pinConversation.mockResolvedValue(undefined)
  })

  it("opens confirmation and removes a confirmed deletion even if refresh fails", async () => {
    fixtures.api.deleteConversation.mockImplementation(async () => {
      fixtures.api.conversations.mockRejectedValue(new Error("offline"))
      return { items: [{ id: conversation.id, ok: true }] }
    })
    render(<ChatPage />)
    fireEvent.click(within(await openMenu()).getByRole("menuitem", { name: "删除" }))
    const dialog = await screen.findByRole("alertdialog")
    expect(within(dialog).getByText("删除对话「删除测试对话」？")).toBeVisible()
    expect(within(dialog).getByText(/关联的未完成自动任务/)).toBeVisible()
    fireEvent.click(within(dialog).getByRole("button", { name: "删除" }))
    await waitFor(() => expect(fixtures.api.deleteConversation).toHaveBeenCalledWith(conversation.id, false))
    await waitFor(() => expect(screen.queryByRole("button", { name: "管理对话「删除测试对话」" })).not.toBeInTheDocument())
  })

  it("keeps the conversation and reports a rejected deletion", async () => {
    fixtures.api.deleteConversation.mockResolvedValue({ items: [{ id: conversation.id, ok: false, error: "对话不可删除" }] })
    render(<ChatPage />)
    fireEvent.click(within(await openMenu()).getByRole("menuitem", { name: "删除" }))
    fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "删除" }))
    await waitFor(() => expect(fixtures.toast.error).toHaveBeenCalledWith("删除失败：对话不可删除"))
    expect(screen.getByRole("button", { name: "管理对话「删除测试对话」" })).toBeVisible()
  })

  it("opens rename and dispatches pin from the same menu", async () => {
    render(<ChatPage />)
    fireEvent.click(within(await openMenu()).getByRole("menuitem", { name: "重命名" }))
    const input = await screen.findByDisplayValue("删除测试对话")
    fireEvent.change(input, { target: { value: "新名称" } })
    fireEvent.keyDown(input, { key: "Enter" })
    await waitFor(() => expect(fixtures.api.renameConversation).toHaveBeenCalledWith(conversation.id, "新名称"))
    fireEvent.click(within(await openMenu()).getByRole("menuitem", { name: "置顶" }))
    await waitFor(() => expect(fixtures.api.pinConversation).toHaveBeenCalledWith(conversation.id, true))
  })
  it("offers deletion for code audit conversations and removes them without deleting the project", async () => {
    fixtures.api.conversations.mockResolvedValue([])
    fixtures.audit.conversations.mockResolvedValue([{ ...conversation, id: "42", agent_key: "mainagent" }])
    fixtures.audit.deleteConversation.mockImplementation(async () => {
      fixtures.audit.conversations.mockRejectedValue(new Error("offline"))
      return { items: [{ id: "42", ok: true }] }
    })
    render(<ChatPage />)
    fireEvent.click(within(await openMenu()).getByRole("menuitem", { name: "删除" }))
    const dialog = await screen.findByRole("alertdialog")
    expect(within(dialog).getByText(/与任务共用的文件/)).toBeVisible()
    fireEvent.click(within(dialog).getByRole("button", { name: "删除" }))
    await waitFor(() => expect(fixtures.audit.deleteConversation).toHaveBeenCalledWith("42", false))
    await waitFor(() => expect(screen.queryByRole("button", { name: "管理对话「删除测试对话」" })).not.toBeInTheDocument())
    expect(fixtures.api.deleteConversation).not.toHaveBeenCalled()
  })

  it("bulk-selects both kinds and retains failed items after partial deletion", async () => {
    fixtures.audit.conversations.mockResolvedValue([{ ...conversation, id: "42", title: "代码审计对话", agent_key: "mainagent" }])
    fixtures.api.deleteConversations.mockResolvedValue({ items: [{ id: conversation.id, ok: false, error: "无法删除" }] })
    fixtures.audit.deleteConversations.mockImplementation(async () => {
      fixtures.audit.conversations.mockRejectedValue(new Error("offline"))
      return { items: [{ id: "42", ok: true }] }
    })
    render(<ChatPage />)
    fireEvent.click(await screen.findByRole("button", { name: "多选" }))
    fireEvent.click(screen.getByRole("checkbox", { name: "选择当前筛选的全部对话" }))
    expect(screen.getByText("已选 2 个")).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "删除" }))
    fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("radio", { name: "是，同步删除关联漏洞" }))
    fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "确认删除" }))
    await waitFor(() => expect(fixtures.audit.deleteConversations).toHaveBeenCalledWith(["42"], true))
    expect(fixtures.api.deleteConversations).toHaveBeenCalledWith([conversation.id], true)
    await waitFor(() => expect(screen.queryByRole("button", { name: "管理对话「代码审计对话」" })).not.toBeInTheDocument())
    expect(screen.getByRole("button", { name: "管理对话「删除测试对话」" })).toBeVisible()
    expect(fixtures.toast.error).toHaveBeenCalledWith(expect.stringContaining("无法删除"))
  })

})
