import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import ChatPage from "../chat-page"
import type { Activity } from "@/types/artex-ai.types"
import type { ConversationFeedPage } from "@/lib/artex/conversation-feed"

const fixture = vi.hoisted(() => ({ api: {
  agents: vi.fn(), chatLLMProfiles: vi.fn(), conversations: vi.fn(), mainSessions: vi.fn(),
  conversationHistory: vi.fn(), conversationMessages: vi.fn(),
} }))
vi.mock("@/services/chat-workspace.service", () => ({ chatWorkspaceAPI: fixture.api, CODE_AUDIT_AGENT: "code_audit", INTRANET_AGENT: "internal_pentest", FIRMWARE_AGENT: "firmware_audit" }))
vi.mock("@/hooks/artex/use-side-questions", () => ({ useSideQuestions: () => ({ handleCommand: () => false }) }))
vi.mock("../side-question-workspace", () => ({ SideQuestionButton: () => null, SideQuestionWorkspace: ({ children }: { children: React.ReactNode }) => children }))
vi.mock("../approval-execution-focus", () => ({ ApprovalExecutionFocus: () => null, useApprovalFocus: () => ({ state: null }), useApprovalHistory: () => ({ ready: true }) }))
vi.mock("../transcript", () => ({ Transcript: ({ activity }: { activity: Activity[] }) => <div data-testid="transcript">{activity.map(item => item.summary).join("\n")}</div> }))

const row = (seq: number, kind: Activity["kind"], summary: string, is_error = false): Activity => ({ seq, kind, summary, is_error, worker: "mainagent", ts: "2026-11-25T06:16:11Z" })
const final = row(5742, "result", "固件最终答复，报告已保存")

describe("firmware chat final reply visibility", () => {
  beforeEach(() => {
    vi.resetAllMocks()
    localStorage.clear()
    window.history.replaceState(null, "", "/ai/chat/")
    fixture.api.agents.mockResolvedValue([])
    fixture.api.chatLLMProfiles.mockResolvedValue([])
    fixture.api.conversations.mockResolvedValue([{ id: "firmware:10", title: "LSW5 固件分析", agent_key: "firmware_audit", running: false, created_at: "2026-11-25T04:42:42Z", updated_at: "2026-11-25T06:16:11Z" }])
    fixture.api.mainSessions.mockResolvedValue({ sessions: [{ seq: 0 }], current: 0 })
    fixture.api.conversationMessages.mockResolvedValue({ items: [], cursor: 5742, running: false })
  })

  it("announces a final reply received while browsing older tool calls and returns to it", async () => {
    let finish!: (page: ConversationFeedPage) => void
    fixture.api.conversationMessages.mockReturnValueOnce(new Promise(resolve => { finish = resolve }))
    fixture.api.conversationHistory.mockImplementation(async (_id, before) => before
      ? { items: [row(5600, "tool_use", "较早工具调用")], cursor: 5600, running: true, hasMore: false }
      : { items: [row(5700, "tool_use", "执行中的工具调用")], cursor: 5700, running: true, hasMore: true })
    const view = render(<ChatPage />)
    fireEvent.click(await screen.findByText("LSW5 固件分析"))
    await screen.findByText("执行中的工具调用")
    const viewport = screen.getByTestId("transcript").closest('[data-slot="scroll-area-viewport"]') as HTMLElement
    Object.defineProperty(viewport, "scrollHeight", { configurable: true, value: 2000 })
    Object.defineProperty(viewport, "clientHeight", { configurable: true, value: 400 })
    viewport.scrollTop = 0
    fireEvent.scroll(viewport)
    await screen.findByText("正在查看历史记录")
    await waitFor(() => expect(screen.getByTestId("transcript")).toHaveTextContent("较早工具调用"))
    await act(async () => finish({ items: [final], cursor: final.seq, running: false }))
    const button = await screen.findByRole("button", { name: "查看最终答复" })
    expect(screen.getByText("本轮已结束，最终答复已保存。", { exact: true })).toBeVisible()
    expect(screen.getByTestId("transcript")).not.toHaveTextContent(final.summary)
    fixture.api.conversationHistory.mockResolvedValue({ items: [final], cursor: final.seq, running: false, hasMore: true })
    fireEvent.click(button)
    await waitFor(() => expect(screen.getByTestId("transcript")).toHaveTextContent(final.summary))
    await waitFor(() => expect(screen.queryByText("正在查看历史记录")).not.toBeInTheDocument())
    expect(viewport.scrollTop).toBe(viewport.scrollHeight)
    expect(fixture.api.conversationHistory).toHaveBeenLastCalledWith("firmware:10:0", 0, 200)
    view.unmount()
  })

  it("does not label an error result as normal completion", async () => {
    fixture.api.conversationHistory.mockResolvedValue({ items: [{ ...final, is_error: true }], cursor: final.seq, running: false, hasMore: false })
    render(<ChatPage />)
    fireEvent.click(await screen.findByText("LSW5 固件分析"))
    expect(await screen.findByText("本轮执行异常，错误说明已保存。")).toBeVisible()
    expect(screen.queryByText("本轮已结束，最终答复已保存。")).not.toBeInTheDocument()
  })

  it("does not reuse an earlier reply after a new user turn", async () => {
    fixture.api.conversationHistory.mockResolvedValue({ items: [final, row(5743, "user", "继续分析")], cursor: 5743, running: false, hasMore: false })
    render(<ChatPage />)
    fireEvent.click(await screen.findByText("LSW5 固件分析"))
    await waitFor(() => expect(screen.getByTestId("transcript")).toHaveTextContent("继续分析"))
    expect(screen.queryByRole("button", { name: "查看最终答复" })).not.toBeInTheDocument()
  })
})
