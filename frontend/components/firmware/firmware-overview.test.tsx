import { beforeEach, describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen, within } from "@testing-library/react"
import { FirmwareOverview } from "./firmware-overview"
import type { FirmwareOverview as Overview } from "@/types/firmware.types"

const fixture = vi.hoisted(() => ({ query: vi.fn(), refetch: vi.fn(), capabilities: vi.fn(), baseline: vi.fn() }))
vi.mock("@/hooks/use-firmware", () => ({ useFirmwareOverview: fixture.query, useFirmwareCapabilities: fixture.capabilities, useFirmwareBaseline: fixture.baseline }))
vi.mock("@/components/shared/feedback/app-error-state", () => ({ AppErrorState: ({ onRetry }: { onRetry: () => void }) => <div role="alert">统计加载失败<button onClick={onRetry}>重试</button></div> }))
const id = "00000000-0000-4000-8000-000000000001"
const data: Overview = {
  projectCount: 21, projectsWithFindings: 8, imageCount: 25, runCount: 30, runningCount: 1, reportCount: 12,
  findingCount: 42, typeCount: 2, critical: 2, high: 10, medium: 20, low: 8, info: 1, unknown: 1,
  types: [{ category: "网络通信安全", count: 30 }, { category: "Web 服务安全", count: 12 }],
  projects: [{ id, displayName: "网关固件", organizationName: "测试组织", imageCount: 2, findingCount: 5, typeCount: 2, runCount: 3, critical: 1, high: 1, medium: 2, low: 1, info: 0, unknown: 0, lastAuditAt: "2026-11-26T00:00:00Z" }],
  page: 1, pageSize: 20, updatedAt: "2026-11-26T00:00:00Z",
}
describe("firmware project overview", () => {
  beforeEach(() => { vi.clearAllMocks(); fixture.query.mockReturnValue({ data, refetch: fixture.refetch, isFetching: false }) })
  it("keeps global totals while paging and links project statistics without querying tools or baseline", () => {
    render(<FirmwareOverview />)
    expect(screen.getByText("8 个项目存在风险")).toBeInTheDocument()
    expect(within(screen.getByRole("region", { name: "风险危害程度分布" })).getByRole("progressbar", { name: "严重风险占比" })).toHaveAttribute("aria-valuenow", "4.8")
    expect(screen.getByRole("link", { name: "网关固件" })).toHaveAttribute("href", `/firmware-audit/projects/${id}`)
    expect(screen.getByRole("link", { name: "项目统计" })).toHaveAttribute("href", `/firmware-audit/overview?projectId=${id}`)
    fireEvent.click(screen.getByRole("button", { name: "下一页" }))
    expect(fixture.query).toHaveBeenLastCalledWith(2, 20, "")
    expect(screen.getByText("42")).toBeInTheDocument()
    expect(screen.queryByText("分析工具状态")).not.toBeInTheDocument()
    expect(screen.queryByText("检查范围")).not.toBeInTheDocument()
    expect(fixture.capabilities).not.toHaveBeenCalled(); expect(fixture.baseline).not.toHaveBeenCalled()
  })
  it("preserves a project scope on refresh and distinguishes errors from empty results", () => {
    const view = render(<FirmwareOverview projectId={id} />)
    expect(fixture.query).toHaveBeenCalledWith(1, 20, id)
    fireEvent.click(screen.getByRole("button", { name: "刷新统计" }))
    expect(fixture.refetch).toHaveBeenCalledOnce()
    fixture.query.mockReturnValue({ error: new Error("offline"), refetch: fixture.refetch })
    view.rerender(<FirmwareOverview projectId={id} />)
    expect(screen.getByRole("alert")).toBeInTheDocument()
    expect(screen.queryByText("暂无固件项目")).not.toBeInTheDocument()
  })
})
