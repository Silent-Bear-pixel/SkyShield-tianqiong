import { beforeEach, describe, expect, it, vi } from "vitest"
import { render, screen } from "@testing-library/react"
import { FirmwareRunDetail } from "./firmware-workbench"
import { FirmwareFindingEvidence } from "./firmware-finding-evidence"

const fixture = vi.hoisted(() => ({ run: vi.fn(), exportReport: { mutateAsync: vi.fn(), isPending: false } }))
vi.mock("@/hooks/use-firmware", () => ({
  useFirmwareRun: fixture.run,
  useFirmwareReport: () => ({ data: { markdown: "新模板报告正文" }, isPending: false }),
  useFirmwareBaseline: () => ({ data: { checks: [{ id: "HW-01", category: "硬件", title: "UART" }, { id: "OTA-03", category: "OTA", title: "真实性" }] } }),
  useFirmwareEvidence: () => ({ data: { evidence: [], totalSize: 0 } }),
  useFirmwareEvidenceDetail: () => ({}),
  useFirmwareMutations: () => ({ exportReport: fixture.exportReport }),
}))
vi.mock("@/components/settings/ai/artex-markdown", () => ({ Markdown: ({ text }: { text: string }) => <div>{text}</div> }))

describe("firmware assessment evidence", () => {
  beforeEach(() => {
    fixture.run.mockReturnValue({ data: { run: { report: "" }, checks: [{ checkId: "HW-01", status: "unknown", reason: "缺少物理证据", evidenceIds: [] }], findings: [] } })
  })
  it("keeps unknown and unassessed separate and labels unfinished exports as drafts", () => {
    render(<FirmwareRunDetail project="project" run="run" />)
    expect(screen.getByText("无法判定")).toBeInTheDocument()
    expect(screen.getByText("未检查")).toBeInTheDocument()
    expect(screen.queryByText("通过（静态范围）")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "下载 Markdown 报告" })).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: "导出 Markdown 草稿" })).toBeEnabled()
    expect(screen.getByRole("button", { name: "导出 PDF 草稿" })).toBeEnabled()
  })
  it("exposes a saved report without inventing passed checks", () => {
    fixture.run.mockReturnValue({ data: { run: { report: "报告正文" }, checks: [], findings: [] } })
    render(<FirmwareRunDetail project="project" run="run" />)
    expect(screen.getByRole("button", { name: "下载 Markdown 报告" })).toBeEnabled()
    expect(screen.getByRole("button", { name: "下载 PDF 报告" })).toBeEnabled()
    expect(screen.getAllByText("未检查")).toHaveLength(2)
  })
  it("renders HTTP raw reproduction as unexecuted text", () => {
    const poc = "GET /download?file=fixture HTTP/1.1\r\nHost: device.example.invalid\r\n\r\n"
    render(<FirmwareFindingEvidence raw={JSON.stringify({ kind: "firmware_audit", finding: { poc, evidenceIds: ["evidence-id"], confidence: "medium", runtimeNotes: "需确认认证前提" } })} />)
    expect(screen.getByText("复现材料（未执行）")).toBeInTheDocument()
    expect(screen.getByText(/GET \/download/).tagName).toBe("PRE")
    expect(screen.getByText("evidence-id")).toBeInTheDocument()
  })
})
