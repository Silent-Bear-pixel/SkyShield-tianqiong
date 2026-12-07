import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { DeleteCodeProject } from "./code-audit-delete-project"

const fixture = vi.hoisted(() => ({ remove: vi.fn() }))
vi.mock("@/hooks/use-workbench", () => ({ useWorkbenchMutations: () => ({ remove: { mutateAsync: fixture.remove, isPending: false } }) }))
vi.mock("sonner", () => ({ toast: { success: vi.fn() } }))

describe("source project reclamation", () => {
  beforeEach(() => { fixture.remove.mockReset() })
  it("requires the project name before deleting source and navigating away", async () => {
    fixture.remove.mockResolvedValue({ files: 123, sourceBytes: 8000 })
    const finished = vi.fn()
    render(<DeleteCodeProject id="project-1" name="订单源码" onDeleted={finished} />)
    fireEvent.click(screen.getByRole("button", { name: "删除项目" }))
    const dialog = screen.getByRole("dialog")
    const confirm = within(dialog).getByRole("button", { name: "确认删除并清理源码" })
    expect(confirm).toBeDisabled()
    expect(fixture.remove).not.toHaveBeenCalled()
    fireEvent.change(within(dialog).getByLabelText("确认删除的项目名称"), { target: { value: "订单源码" } })
    fireEvent.click(confirm)
    await waitFor(() => expect(fixture.remove).toHaveBeenCalledWith("project-1"))
    await waitFor(() => expect(finished).toHaveBeenCalledOnce())
  })
  it("keeps the dialog open and explains a live-execution rejection", async () => {
    fixture.remove.mockRejectedValue({ message: "Request failed with status code 409", response: { data: { error: { code: "CONFLICT", message: "项目仍有运行中的对话，请先停止" } } } })
    render(<DeleteCodeProject id="project-1" name="订单源码" />)
    fireEvent.click(screen.getByRole("button", { name: "删除项目" }))
    fireEvent.change(screen.getByLabelText("确认删除的项目名称"), { target: { value: "订单源码" } })
    fireEvent.click(screen.getByRole("button", { name: "确认删除并清理源码" }))
    expect(await screen.findByRole("alert")).toHaveTextContent("请先停止")
    expect(screen.getByRole("dialog")).toBeVisible()
  })
})
