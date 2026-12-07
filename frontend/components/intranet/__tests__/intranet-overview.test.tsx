import { beforeEach, describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen, within } from "@testing-library/react"
import { IntranetOverview } from "../intranet-overview"
import type { IntranetOverview as Overview } from "@/types/intranet.types"

const fixture = vi.hoisted(() => ({ query: vi.fn(), refetch: vi.fn() }))
vi.mock("@/hooks/use-intranet", () => ({ useIntranetOverview: fixture.query }))
vi.mock("../intranet-selectors", () => ({ IntranetOrganizationSelect: ({ value, onChange }: { value: number; onChange: (id: number) => void }) => <select aria-label="所属组织" value={value} onChange={event => onChange(Number(event.target.value))}><option value={0}>全部组织</option><option value={7}>测试组织</option></select> }))
vi.mock("@/components/shared/feedback/app-error-state", () => ({ AppErrorState: ({ onRetry }: { onRetry: () => void }) => <div role="alert">加载失败<button onClick={onRetry}>重试</button></div> }))

const base: Overview = {
  projectCount: 3, hostCount: 18, serviceCount: 42, findingCount: 21,
  critical: 1, high: 4, medium: 8, low: 5, info: 2, unknown: 1,
  typeCount: 3, types: [{ vulnclass: "弱口令", count: 10 }, { vulnclass: "未授权访问", count: 8 }, { vulnclass: "未分类", count: 3 }],
  runningScans: 1, completedScans: 6, failedScans: 2,
}

describe("intranet overview distributions", () => {
  beforeEach(() => {
    fixture.query.mockReset(); fixture.refetch.mockReset()
    fixture.query.mockReturnValue({ data: base, refetch: fixture.refetch, isFetching: false })
  })
  it("shows all severity shares and complete type totals with existing scan metrics", () => {
    render(<IntranetOverview />)
    const severity = within(screen.getByRole("region", { name: "漏洞危害程度分布" }))
    for (const name of ["严重", "高危", "中危", "低危", "信息", "未定级"]) expect(severity.getByRole("progressbar", { name: `${name}漏洞占比` })).toBeInTheDocument()
    expect(severity.getByRole("progressbar", { name: "严重漏洞占比" })).toHaveAttribute("aria-valuenow", "4.8")
    const types = within(screen.getByRole("region", { name: "漏洞类型分布" }))
    expect(types.getByText("共 3 类 · 按数量从高到低排列")).toBeInTheDocument()
    expect(types.getAllByRole("row")).toHaveLength(4)
    expect(types.getByRole("progressbar", { name: "弱口令占比" })).toHaveAttribute("aria-valuenow", "47.6")
    expect(within(screen.getByRole("region", { name: "扫描任务统计" })).getByText("失败／部分完成")).toBeInTheDocument()
  })
  it("keeps organization and project scopes when loading or refreshing", () => {
    const { unmount } = render(<IntranetOverview />)
    fireEvent.change(screen.getByRole("combobox", { name: "所属组织" }), { target: { value: "7" } })
    expect(fixture.query).toHaveBeenLastCalledWith(7, "")
    fireEvent.click(screen.getByRole("button", { name: "刷新" }))
    expect(fixture.refetch).toHaveBeenCalledOnce()
    unmount()
    render(<IntranetOverview projectId="project-fixture" />)
    expect(fixture.query).toHaveBeenLastCalledWith(0, "project-fixture")
    expect(screen.queryByRole("combobox", { name: "所属组织" })).not.toBeInTheDocument()
  })
  it("keeps zero shares and an explicit empty state without hiding either distribution", () => {
    fixture.query.mockReturnValue({ data: { ...base, projectCount: 0, findingCount: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0, typeCount: 0, types: [] }, refetch: fixture.refetch })
    render(<IntranetOverview />)
    for (const bar of screen.getAllByRole("progressbar")) expect(bar).toHaveAttribute("aria-valuenow", "0")
    expect(screen.getByText(/尚无已登记漏洞/)).toBeInTheDocument()
    expect(screen.queryByText(/NaN|Infinity/)).not.toBeInTheDocument()
  })
  it("shows loading and error states separately from empty results", () => {
    fixture.query.mockReturnValue({ isPending: true, refetch: fixture.refetch })
    const { rerender } = render(<IntranetOverview />)
    expect(screen.getByRole("status", { name: "正在加载内网概况" })).toBeInTheDocument()
    fixture.query.mockReturnValue({ error: new Error("offline"), refetch: fixture.refetch })
    rerender(<IntranetOverview />)
    expect(screen.getByRole("alert")).toBeInTheDocument()
    expect(screen.queryByText(/尚无已登记漏洞/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "重试" }))
    expect(fixture.refetch).toHaveBeenCalledOnce()
  })
})
