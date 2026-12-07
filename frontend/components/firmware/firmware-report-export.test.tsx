import { beforeEach, describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { FirmwareReportExport } from "./firmware-report-export"

const { report, reportPDF } = vi.hoisted(() => ({ report: vi.fn(), reportPDF: vi.fn() }))
vi.mock("@/services/firmware.service", () => ({ FirmwareService: { report, reportPDF } }))

describe("firmware report download", () => {
  beforeEach(() => {
    report.mockReset()
    reportPDF.mockReset()
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: vi.fn(() => "blob:fixture"), revokeObjectURL: vi.fn() }))
  })
  it("downloads the saved filename and content through a connected anchor", async () => {
    report.mockResolvedValue({ filename: "20261125-camera.bin-安全测试报告.md", markdown: "# Report\n\nEvidence" })
    let filename = ""
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) { expect(this.isConnected).toBe(true); filename = this.download })
    render(<FirmwareReportExport project="p" run="r" ready />)
    fireEvent.click(screen.getByRole("button", { name: "下载 Markdown 报告" }))
    await waitFor(() => expect(click).toHaveBeenCalled())
    expect(report).toHaveBeenCalledWith("p", "r", false)
    expect(filename).toBe("20261125-camera.bin-安全测试报告.md")
    expect(URL.createObjectURL).toHaveBeenCalledWith(expect.any(Blob))
    click.mockRestore()
  })
  it("requests a draft explicitly and shows export errors", async () => {
    report.mockRejectedValue(new Error("结果正在更新，请重试"))
    render(<FirmwareReportExport project="p" run="r" ready={false} />)
    fireEvent.click(screen.getByRole("button", { name: "导出 Markdown 草稿" }))
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("结果正在更新"))
    expect(report).toHaveBeenCalledWith("p", "r", true)
    expect(screen.getByRole("button", { name: "导出 Markdown 草稿" })).toBeEnabled()
  })
  it.each([true, false])("downloads a PDF with the server filename and preserves draft choice: %s", async ready => {
    const filename = ready ? "20261127-camera.bin-安全测试报告.pdf" : "20261127-camera.bin-安全测试报告-草稿.pdf"
    const blob = new Blob(["%PDF-1.7\nfixture"], { type: "application/pdf" })
    reportPDF.mockResolvedValue({ filename, blob })
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) { expect(this.isConnected).toBe(true); expect(this.download).toBe(filename) })
    render(<FirmwareReportExport project="p" run="r" ready={ready} />)
    fireEvent.click(screen.getByRole("button", { name: ready ? "下载 PDF 报告" : "导出 PDF 草稿" }))
    await waitFor(() => expect(click).toHaveBeenCalled())
    expect(reportPDF).toHaveBeenCalledWith("p", "r", !ready)
    expect(report).not.toHaveBeenCalled()
    expect(URL.createObjectURL).toHaveBeenCalledWith(blob)
    click.mockRestore()
  })
  it("keeps Markdown available after a PDF renderer failure", async () => {
    reportPDF.mockRejectedValue(new Error("PDF 导出需要安装 Chromium"))
    render(<FirmwareReportExport project="p" run="r" ready />)
    fireEvent.click(screen.getByRole("button", { name: "下载 PDF 报告" }))
    expect(await screen.findByRole("alert")).toHaveTextContent("需要安装 Chromium")
    expect(screen.getByRole("button", { name: "下载 Markdown 报告" })).toBeEnabled()
  })
})
