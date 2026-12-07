import { beforeEach, describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { CodeAuditProject } from "./code-audit-workbench"
import { toast } from "sonner"

const fixtures = vi.hoisted(() => ({ upload: vi.fn(), run: vi.fn(), control: vi.fn(), revisions: vi.fn(), runs: [] as unknown[] }))
const revision = { id: "rev1", displayName: "source.zip", sha256: "abcde1234567", fileCount: 3 }
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock("@/hooks/use-organizations", () => ({ useOrganizations: () => ({ data: { organizations: [] } }) }))
vi.mock("@/hooks/use-workbench", () => ({
  useWorkbenchProjects: vi.fn(),
  useWorkbenchProject: () => ({ data: { name: "订单代码", organizationName: "测试组织" } }),
  useWorkbenchRevisions: (...args: unknown[]) => fixtures.revisions(...args),
  useWorkbenchRuns: () => ({ data: { runs: fixtures.runs, totalSize: fixtures.runs.length } }),
  useWorkbenchMutations: () => ({ remove: { mutateAsync: vi.fn() }, removeRun: { mutateAsync: vi.fn() }, upload: { mutateAsync: fixtures.upload }, run: { mutateAsync: fixtures.run }, control: { mutateAsync: fixtures.control } }),
}))
vi.mock("@/components/shared/loading/content-handoff", () => ({ ContentHandoff: ({ children }: { children: React.ReactNode }) => <>{children}</> }))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

describe("code audit project flow", () => {
  beforeEach(() => {
    fixtures.upload.mockReset(); fixtures.run.mockReset(); fixtures.control.mockReset()
    vi.mocked(toast.success).mockClear()
    fixtures.upload.mockResolvedValue({ id: "rev1" })
    fixtures.run.mockResolvedValue({ id: "run1" })
    fixtures.control.mockResolvedValue({})
    fixtures.runs = []
    fixtures.revisions.mockReset().mockReturnValue({ data: { revisions: [revision], totalSize: 1 } })
  })

  it.each(["failed", "paused"])("resumes a %s audit using its existing task", async (status) => {
    fixtures.runs = [{ id: "saved-run", taskId: "8", status, goal: "已保存进度的审计", findingCount: 3, errorMessage: "规划者调用失败" }]
    render(<CodeAuditProject id="project1" />)
    fireEvent.click(screen.getByRole("button", { name: "恢复" }))
    await waitFor(() => expect(fixtures.control).toHaveBeenCalledWith({ taskId: "8", action: "resume" }))
    expect(fixtures.run).not.toHaveBeenCalled()
  })
  it("selects the latest uploaded version when entering an existing project", async () => {
    fixtures.revisions.mockReturnValue({ isPending: true })
    const { rerender } = render(<CodeAuditProject id="project1" />)
    const create = screen.getByRole("button", { name: "创建审计任务" })
    expect(create).toBeDisabled()
    expect(create).toHaveAccessibleDescription("正在加载源码版本，请稍候…")

    fixtures.revisions.mockReturnValue({ data: { revisions: [revision, { ...revision, id: "rev0" }], totalSize: 2 } })
    rerender(<CodeAuditProject id="project1" />)
    await waitFor(() => expect(create).toBeEnabled())
    expect(screen.getByLabelText("审计版本")).toHaveValue("rev1")
    fireEvent.click(create)
    await waitFor(() => expect(fixtures.run).toHaveBeenCalledWith(expect.objectContaining({
      id: "project1", input: expect.objectContaining({ revisionId: "rev1" }),
    })))
    expect(fixtures.control).not.toHaveBeenCalled()
  })

  it("keeps the default version when paging or refreshing the version list", async () => {
    fixtures.revisions.mockImplementation((_id, page) => ({ data: { revisions: [{ ...revision, id: page === 1 ? "rev1" : "older-revision" }], totalSize: 21 } }))
    const { rerender } = render(<CodeAuditProject id="project1" />)
    const select = screen.getByLabelText("审计版本")
    await waitFor(() => expect(select).toHaveValue("rev1"))
    fireEvent.click(within(select.closest("section")!).getByRole("button", { name: "下一页" }))
    expect(fixtures.revisions).toHaveBeenLastCalledWith("project1", 2)
    expect(select).toHaveValue("rev1")

    fixtures.revisions.mockReturnValue({ data: { revisions: [{ ...revision, id: "another-revision" }], totalSize: 21 } })
    rerender(<CodeAuditProject id="project1" />)
    expect(select).toHaveValue("rev1")
    fireEvent.click(screen.getByRole("button", { name: "创建审计任务" }))
    await waitFor(() => expect(fixtures.run).toHaveBeenCalledWith(expect.objectContaining({ input: expect.objectContaining({ revisionId: "rev1" }) })))
  })

  it("preserves manual choices and explains an empty source selection or goal", async () => {
    fixtures.revisions.mockReturnValue({ data: { revisions: [revision, { ...revision, id: "rev0" }], totalSize: 2 } })
    const { rerender } = render(<CodeAuditProject id="project1" />)
    const select = screen.getByLabelText("审计版本")
    const create = screen.getByRole("button", { name: "创建审计任务" })
    fireEvent.change(select, { target: { value: "rev0" } })
    fixtures.revisions.mockReturnValue({ data: { revisions: [{ ...revision, id: "rev2" }, revision, { ...revision, id: "rev0" }], totalSize: 3 } })
    rerender(<CodeAuditProject id="project1" />)
    expect(select).toHaveValue("rev0")
    fireEvent.change(select, { target: { value: "" } })
    expect(create).toBeDisabled()
    expect(create).toHaveAccessibleDescription("请选择审计版本后创建审计任务。")
    fireEvent.click(create)
    expect(fixtures.run).not.toHaveBeenCalled()

    fireEvent.change(select, { target: { value: "rev1" } })
    fireEvent.change(screen.getByLabelText("审计意图"), { target: { value: "   " } })
    expect(create).toBeDisabled()
    expect(create).toHaveAccessibleDescription("请填写审计意图后创建审计任务。")
    fireEvent.change(screen.getByLabelText("审计意图"), { target: { value: "审计授权" } })
    expect(create).toBeEnabled()
  })

  it("keeps creation disabled after a version load failure and selects a version after retry", async () => {
    const refetch = vi.fn()
    fixtures.revisions.mockReturnValue({ error: new Error("版本加载失败"), refetch })
    const { rerender } = render(<CodeAuditProject id="project1" />)
    const create = screen.getByRole("button", { name: "创建审计任务" })
    expect(create).toBeDisabled()
    expect(create).toHaveAccessibleDescription("源码版本加载失败，请重试后创建审计任务。")
    fixtures.revisions.mockReturnValue({ data: { revisions: [revision], totalSize: 1 } })
    rerender(<CodeAuditProject id="project1" />)
    await waitFor(() => expect(create).toBeEnabled())
    expect(screen.getByLabelText("审计版本")).toHaveValue("rev1")
  })

  it("requires a source version and creates a draft without silently starting it", async () => {
    fixtures.revisions.mockReturnValue({ data: { revisions: [], totalSize: 0 } })
    // Re-uploading an old archive can return a revision outside the current page.
    fixtures.upload.mockResolvedValueOnce({ id: "older-revision" })
    render(<CodeAuditProject id="project1" />)
    const create = screen.getByRole("button", { name: "创建审计任务" })
    expect(create).toBeDisabled()
    expect(create).toHaveAccessibleDescription("请先上传源码 ZIP 文件，再创建审计任务。")
    const file = new File(["zip"], "source.zip")
    fireEvent.change(screen.getByLabelText("源码 ZIP 文件"), { target: { files: [file] } })
    fireEvent.click(screen.getByRole("button", { name: "上传源码" }))
    await waitFor(() => expect(fixtures.upload).toHaveBeenCalledWith({ id: "project1", file }))
    await waitFor(() => expect(create).toBeEnabled())
    expect(screen.getByLabelText("审计版本")).toHaveValue("older-revision")
    fireEvent.click(create)
    await waitFor(() => expect(fixtures.run).toHaveBeenCalledWith(expect.objectContaining({ input: expect.objectContaining({ revisionId: "older-revision", workerCount: 3, requestId: expect.any(String) }) })))
    expect(fixtures.control).not.toHaveBeenCalled()
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith("任务已创建，点击启动开始审计"))
  })
  it("uses the bound AI task for start and exposes its exploration link", async () => {
    fixtures.runs = [{ id: "run1", taskId: "123", status: "created", queued: false, goal: "审计授权", findingCount: 0 }]
    render(<CodeAuditProject id="project1" />)
    fireEvent.click(screen.getByRole("button", { name: "启动" }))
    await waitFor(() => expect(fixtures.control).toHaveBeenCalledWith({ taskId: "123", action: "start" }))
    expect(screen.getByRole("link", { name: "探索图与过程" })).toHaveAttribute("href", "/code-audit/tasks/123")
  })

  it("reuses the receipt after a failed response and starts a new receipt after success", async () => {
    fixtures.run.mockRejectedValueOnce(new Error("connection lost"))
    render(<CodeAuditProject id="project1" />)
    fireEvent.change(screen.getByLabelText("审计版本"), { target: { value: "rev1" } })
    const create = screen.getByRole("button", { name: "创建审计任务" })
    fireEvent.click(create)
    await waitFor(() => expect(fixtures.run).toHaveBeenCalledTimes(1))
    const first = fixtures.run.mock.calls[0][0].input.requestId
    fireEvent.click(create)
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith("任务已创建，点击启动开始审计"))
    expect(fixtures.run.mock.calls[1][0].input.requestId).toBe(first)
    fireEvent.click(create)
    await waitFor(() => expect(fixtures.run).toHaveBeenCalledTimes(3))
    expect(fixtures.run.mock.calls[2][0].input.requestId).not.toBe(first)
  })
})
