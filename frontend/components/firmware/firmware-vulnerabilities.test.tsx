import { beforeEach, describe, expect, it, vi } from "vitest"
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react"
import { FirmwareVulnerabilities } from "./firmware-vulnerabilities"
import type { FirmwareVulnerability, FirmwareVulnerabilityFilter, FirmwareVulnerabilityList } from "@/types/firmware-vulnerability.types"

const mocks = vi.hoisted(() => ({ list: vi.fn(), review: vi.fn(), remove: vi.fn(), export: vi.fn() }))
vi.mock("@/hooks/use-firmware-vulnerabilities", () => ({
  useFirmwareVulnerabilities: mocks.list,
  useFirmwareVulnerabilityActions: () => ({ review: { mutateAsync: mocks.review }, remove: { mutateAsync: mocks.remove }, exportCSV: { mutate: mocks.export } }),
}))
vi.mock("./firmware-vulnerability-detail", async importOriginal => ({
  ...await importOriginal<typeof import("./firmware-vulnerability-detail")>(),
  FirmwareVulnerabilityDetailDrawer: ({ vulnerability }: { vulnerability: FirmwareVulnerability }) => <div role="dialog" aria-label="固件漏洞详情">{vulnerability.displayName} · 详情</div>,
}))
const first: FirmwareVulnerability = { id: "10000000-0000-4000-8000-000000000001", name: "firmwareVulnerabilities/10000000-0000-4000-8000-000000000001", displayName: "越界写 fixture", category: "NET-03", categoryLabel: "网络通信安全", severity: "high", confidence: "high", location: "parser:42", projectId: "20000000-0000-4000-8000-000000000001", projectName: "网关项目", organizationId: 1, organizationName: "测试组织", imageId: "30000000-0000-4000-8000-000000000001", imageName: "gateway.bin", sha256: "a".repeat(64), reviewed: false, canManage: true, occurrenceCount: 2, firstSeenAt: "2026-11-01T00:00:00Z", lastSeenAt: "2026-11-30T00:00:00Z" }
const data: FirmwareVulnerabilityList = { vulnerabilities: [first], totalSize: 1, summary: { total: 1, pending: 1, reviewed: 0, critical: 0, high: 1, medium: 0, low: 0, info: 0, unknown: 0 }, options: { projects: [{ id: first.projectId, label: first.projectName }], images: [{ id: first.imageId, label: first.imageName }], organizations: [{ id: "1", label: first.organizationName }], categories: [{ id: first.category, label: first.categoryLabel }] } }
beforeEach(() => {
  vi.clearAllMocks()
  mocks.list.mockReturnValue({ data, refetch: vi.fn(), isPending: false })
  mocks.review.mockResolvedValue({ affectedCount: 1 })
  mocks.remove.mockResolvedValue({ affectedCount: 1 })
})

describe("firmware vulnerability management", () => {
  it("opens firmware-specific details from the inventory and keeps project scope", () => {
    render(<FirmwareVulnerabilities projectId={first.projectId} />)
    expect(mocks.list).toHaveBeenLastCalledWith(expect.objectContaining({ projectId: first.projectId }))
    fireEvent.click(screen.getByText(first.displayName))
    expect(screen.getByRole("dialog", { name: "固件漏洞详情" })).toHaveTextContent("越界写 fixture · 详情")
    expect(screen.getByText(first.imageName)).toBeVisible()
    expect(screen.queryByText("漏洞复现录屏")).not.toBeInTheDocument()
  })
  it("commits search and review filters to the server and exports the same filter", () => {
    render(<FirmwareVulnerabilities />)
    const input = screen.getByPlaceholderText("搜索漏洞名称、位置、固件或 SHA256")
    fireEvent.change(input, { target: { value: "parser" } }); fireEvent.keyDown(input, { key: "Enter" })
    fireEvent.click(screen.getByRole("tab", { name: /已审查/ }))
    expect(mocks.list).toHaveBeenLastCalledWith(expect.objectContaining({ query: "parser", review: "reviewed", page: 1 }))
    fireEvent.click(screen.getByRole("button", { name: "导出筛选结果" }))
    expect(mocks.export).toHaveBeenCalledWith(expect.objectContaining({ query: "parser", review: "reviewed" }), expect.anything())
  })
  it("reviews selected findings and requires explicit confirmation to remove management entries", async () => {
    render(<FirmwareVulnerabilities />)
    fireEvent.click(screen.getByRole("checkbox", { name: `选择 ${first.displayName}` }))
    fireEvent.click(screen.getByRole("button", { name: "标记为已审查" }))
    await waitFor(() => expect(mocks.review).toHaveBeenCalledWith({ ids: [first.id], reviewed: true }))
    await waitFor(() => expect(screen.getByRole("checkbox", { name: `选择 ${first.displayName}` })).not.toBeChecked())
    fireEvent.click(screen.getByRole("checkbox", { name: `选择 ${first.displayName}` }))
    fireEvent.click(screen.getByRole("button", { name: "删除" }))
    const dialog = screen.getByRole("dialog")
    expect(dialog).toHaveTextContent("原始分析证据、任务和报告保留")
    expect(mocks.remove).not.toHaveBeenCalled()
    fireEvent.click(within(dialog).getByRole("button", { name: "确认删除" }))
    await waitFor(() => expect(mocks.remove).toHaveBeenCalledWith([first.id]))
  })
  it("clears selection when filters change and disables writes for read-only findings", () => {
    mocks.list.mockImplementation((_filter: FirmwareVulnerabilityFilter) => ({ data: { ...data, vulnerabilities: [{ ...first, canManage: false }] }, refetch: vi.fn() }))
    render(<FirmwareVulnerabilities />)
    fireEvent.click(screen.getByRole("checkbox", { name: `选择 ${first.displayName}` }))
    expect(screen.getByRole("button", { name: "标记为已审查" })).toBeDisabled()
    fireEvent.click(screen.getByRole("tab", { name: /待审查/ }))
    expect(screen.getByRole("checkbox", { name: `选择 ${first.displayName}` })).not.toBeChecked()
  })
})
