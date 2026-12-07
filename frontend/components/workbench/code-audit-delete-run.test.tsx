import { beforeEach, describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { DeleteCodeAuditRun } from "./code-audit-delete-run"

const fixture = vi.hoisted(() => ({ remove: vi.fn() }))
vi.mock("@/hooks/use-workbench", () => ({ useWorkbenchMutations: () => ({ removeRun: { mutateAsync: fixture.remove, isPending: false } }) }))
vi.mock("sonner", () => ({ toast: { success: vi.fn() } }))

describe("audit task deletion", () => {
  beforeEach(() => { fixture.remove.mockReset() })
  it("confirms the data scope and leaves cancellation harmless", () => {
    render(<DeleteCodeAuditRun project="project-1" run="run-1" goal="审计权限" />)
    fireEvent.click(screen.getByRole("button", { name: "删除任务" }))
    expect(screen.getByRole("dialog")).toHaveTextContent("漏洞、报告、对话和执行记录")
    expect(screen.getByRole("dialog")).toHaveTextContent("项目源码和其他任务保留")
    fireEvent.click(screen.getByRole("button", { name: "取消" }))
    expect(fixture.remove).not.toHaveBeenCalled()
  })
  it("deletes the selected project/run only after confirmation", async () => {
    fixture.remove.mockResolvedValue({ id: "run-1", cleanupPending: false })
    const finished = vi.fn()
    render(<DeleteCodeAuditRun project="project-1" run="run-1" goal="审计权限" onDeleted={finished} />)
    fireEvent.click(screen.getByRole("button", { name: "删除任务" }))
    expect(fixture.remove).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("button", { name: "确认删除任务及审计数据" }))
    await waitFor(() => expect(fixture.remove).toHaveBeenCalledWith({ project: "project-1", run: "run-1" }))
    await waitFor(() => expect(finished).toHaveBeenCalledOnce())
  })
  it("shows an execution conflict and lets the user retry", async () => {
    fixture.remove.mockRejectedValue({ response: { data: { error: { message: "任务仍在执行，请先停止" } } } })
    render(<DeleteCodeAuditRun project="project-1" run="run-1" goal="审计权限" />)
    fireEvent.click(screen.getByRole("button", { name: "删除任务" }))
    fireEvent.click(screen.getByRole("button", { name: "确认删除任务及审计数据" }))
    expect(await screen.findByRole("alert")).toHaveTextContent("请先停止")
    expect(screen.getByRole("dialog")).toBeVisible()
  })
})
