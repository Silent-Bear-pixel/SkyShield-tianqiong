import { beforeEach, describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { FirmwareDelete } from "./firmware-delete"
const fixture = vi.hoisted(() => ({ remove: vi.fn(), task: vi.fn(), toast: vi.fn() }))
vi.mock("@/hooks/use-firmware", () => ({ useFirmwareMutations: () => ({ remove: { mutateAsync: fixture.remove, isPending: false }, removeTask: { mutateAsync: fixture.task, isPending: false } }) }))
vi.mock("@/services/ai-deletion.service", () => ({ AIDeletionService: { task: fixture.task } }))
vi.mock("sonner", () => ({ toast: { success: fixture.toast } }))
describe("firmware deletion", () => {
  beforeEach(() => vi.clearAllMocks())
  it("requires explicit confirmation and explains project file deletion", async () => {
    fixture.remove.mockResolvedValue({ cleanupPending: false })
    const done = vi.fn()
    render(<FirmwareDelete project="project" name="固件项目" onDeleted={done} />)
    fireEvent.click(screen.getByRole("button", { name: "删除项目" }))
    expect(screen.getByText(/将永久删除项目内全部固件/)).toBeInTheDocument()
    expect(fixture.remove).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("button", { name: "确认删除项目及关联文件" }))
    await waitFor(() => expect(done).toHaveBeenCalledOnce())
    expect(fixture.remove).toHaveBeenCalledWith("project")
    expect(fixture.toast).toHaveBeenCalledWith("项目及关联文件已删除")
  })
  it("keeps errors visible and permits a task deletion retry with honest cleanup state", async () => {
    fixture.task.mockRejectedValueOnce(new Error("项目仍有正在执行的任务，请先停止")).mockResolvedValueOnce({ items: [{ id: "12", ok: true, cleanupPending: true }] })
    render(<QueryClientProvider client={new QueryClient()}><FirmwareDelete task="12" name="静态分析" /></QueryClientProvider>)
    fireEvent.click(screen.getByRole("button", { name: "删除任务" }))
    expect(screen.getByText("是否同步删除关联漏洞？")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "确认删除任务" }))
    await screen.findByRole("alert")
    expect(fixture.toast).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("button", { name: "确认删除任务" }))
    await waitFor(() => expect(fixture.toast).toHaveBeenCalledWith("任务已删除，关联文件正在后台清理"))
    expect(fixture.task).toHaveBeenLastCalledWith("12", false)
  })
})
