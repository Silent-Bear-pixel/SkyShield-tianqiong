import { beforeEach, describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen, within } from "@testing-library/react"
import { CodeAuditOverview } from "./code-audit-overview"
import type { CodeAuditOverview as Overview } from "@/types/workbench.types"

const fixture = vi.hoisted(() => ({ query: vi.fn(), refetch: vi.fn() }))
vi.mock("@/hooks/use-workbench", () => ({ useCodeAuditOverview: fixture.query }))
vi.mock("@/components/shared/feedback/app-error-state", () => ({ AppErrorState: ({ onRetry }: { onRetry: () => void }) => <div role="alert">统计加载失败<button onClick={onRetry}>重试</button></div> }))

const id = "00000000-0000-4000-8000-000000000001"
const base: Overview = {
  projectCount: 21, projectsWithFindings: 8, findingCount: 42, typeCount: 2, runCount: 30,
  critical: 2, high: 10, medium: 20, low: 8, info: 1, unknown: 1,
  types: [{ vulnclass: "SQLI", count: 30 }, { vulnclass: "XSS", count: 12 }],
  projects: [{ id, displayName: "订单服务", organizationName: "测试组织", findingCount: 5, typeCount: 2, runCount: 3, critical: 1, high: 1, medium: 2, low: 1, info: 0, unknown: 0, lastAuditAt: "2026-11-19T12:00:00Z" }],
  page: 1, pageSize: 20, updatedAt: "2026-11-19T12:00:00Z",
}

describe("code audit overview", () => {
  beforeEach(() => {
    fixture.query.mockReset(); fixture.refetch.mockReset()
    fixture.query.mockReturnValue({ data: base, refetch: fixture.refetch, isFetching: false })
  })
  it("shows full summary, four severity levels and project evidence links", () => {
    render(<CodeAuditOverview />)
    expect(screen.getByText("42")).toBeInTheDocument()
    expect(screen.getByText("8 个项目存在漏洞")).toBeInTheDocument()
    expect(screen.getByText(/累计 30 个审计任务/)).toBeInTheDocument()
    const severity = screen.getByRole("region", { name: "漏洞危害程度分布" })
    for (const label of ["严重", "高危", "中危", "低危", "信息", "未定级"]) expect(within(severity).getByRole("progressbar", { name: `${label}漏洞占比` })).toBeInTheDocument()
    expect(within(severity).getByRole("progressbar", { name: "严重漏洞占比" }).firstElementChild).toHaveStyle({ width: "4.8%" })
    expect(within(screen.getByRole("region", { name: "漏洞类型分布" })).getByText("SQLI")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "订单服务" })).toHaveAttribute("href", `/code-audit/projects/${id}`)
    expect(screen.getByRole("link", { name: "项目统计" })).toHaveAttribute("href", `/code-audit/overview?projectId=${id}`)
    expect(screen.getByText(/不同步至“组织与风险/)).toBeInTheDocument()
  })
  it("paginates projects without replacing summary with page totals", () => {
    render(<CodeAuditOverview />)
    fireEvent.click(screen.getByRole("button", { name: "下一页" }))
    expect(fixture.query).toHaveBeenLastCalledWith(2, 20, "")
    expect(screen.getByText("42")).toBeInTheDocument()
  })
  it("keeps optional project scope while paging and refreshing", () => {
    render(<CodeAuditOverview projectId={id} />)
    expect(fixture.query).toHaveBeenCalledWith(1, 20, id)
    expect(screen.getByText("订单服务 · 统计")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "全部项目概况" })).toHaveAttribute("href", "/code-audit/overview")
    fireEvent.click(screen.getByRole("button", { name: "刷新统计" }))
    expect(fixture.refetch).toHaveBeenCalledOnce()
  })
  it("shows an empty project state and preserves zero summary", () => {
    fixture.query.mockReturnValue({ data: { ...base, projectCount: 0, findingCount: 0, typeCount: 0, projectsWithFindings: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0, types: [], projects: [] }, refetch: fixture.refetch })
    render(<CodeAuditOverview />)
    expect(screen.getByText("暂无源码项目")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "创建源码项目" })).toBeInTheDocument()
  })
  it("keeps load failures distinct from a zero-finding result", () => {
    fixture.query.mockReturnValue({ error: new Error("offline"), refetch: fixture.refetch })
    render(<CodeAuditOverview />)
    expect(screen.getByRole("alert")).toBeInTheDocument()
    expect(screen.queryByText("暂无源码项目")).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "重试" }))
    expect(fixture.refetch).toHaveBeenCalledOnce()
  })
})
