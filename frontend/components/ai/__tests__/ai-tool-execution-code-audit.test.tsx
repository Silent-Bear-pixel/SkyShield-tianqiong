import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { AIToolExecutionList } from "../ai-tool-execution-list"

const fixture = vi.hoisted(() => ({ list: vi.fn(), detail: vi.fn() }))
vi.mock("@/hooks/use-ai-tool-executions", () => ({
  useAIToolExecutions: (...args: unknown[]) => {
    fixture.list(...args)
    return { data: { executions: [{ id: "91", taskId: "42", tool: "report_finding", conversation: "代码审计上下文", status: "succeeded", createdAt: "2026-11-19T00:00:00Z" }], nextBefore: "" } }
  },
  useAIToolExecution: (...args: unknown[]) => { fixture.detail(...args); return { data: { tool: "report_finding", conversation: "代码审计上下文", input: "源码引用", output: "已归集漏洞" } } },
}))

describe("code audit executions in the shared AI workbench", () => {
  beforeEach(() => { vi.clearAllMocks(); window.history.replaceState(null, "", "/ai/tool-executions/") })
  it("selects code audit records without opening another workbench page", async () => {
    render(<AIToolExecutionList />)
    fireEvent.click(screen.getByRole("tab", { name: "代码审计" }))
    await waitFor(() => expect(fixture.list).toHaveBeenLastCalledWith("task", "", "", "code_audit"))
    expect(window.location.pathname).toBe("/ai/tool-executions/")
    expect(window.location.search).toBe("?source=code_audit")
    fireEvent.click(screen.getByRole("button", { name: "detail" }))
    expect(fixture.detail).toHaveBeenLastCalledWith("task", "91", "code_audit")
    expect(await screen.findByText("已归集漏洞")).toBeVisible()
  })
  it("restores the code audit filter from its shared-page URL", async () => {
    window.history.replaceState(null, "", "/ai/tool-executions/?source=code_audit")
    render(<AIToolExecutionList />)
    await waitFor(() => expect(fixture.list).toHaveBeenLastCalledWith("task", "", "", "code_audit"))
    expect(screen.getByRole("link", { name: "代码审计上下文" })).toHaveAttribute("href", "/code-audit/tasks/42")
  })
})
