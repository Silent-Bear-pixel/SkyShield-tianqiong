import { beforeEach, expect, it, vi } from "vitest"
import { FirmwareService } from "../firmware.service"

const get = vi.hoisted(() => vi.fn())
vi.mock("@/lib/api-client", () => ({ api: { get } }))
const project = "11111111-1111-4111-8111-111111111111"
const run = "22222222-2222-4222-8222-222222222222"
beforeEach(() => { get.mockReset() })

it("uses the PDF endpoint and UTF-8 attachment filename", async () => {
  const filename = "20261127-摄像头.bin-安全测试报告-草稿.pdf"
  const blob = new Blob(["%PDF-1.7"], { type: "application/pdf" })
  get.mockResolvedValue({ data: blob, headers: { "content-disposition": `attachment; filename*=utf-8''${encodeURIComponent(filename)}` } })
  expect(await FirmwareService.reportPDF(project, run, true)).toEqual({ filename, blob })
  expect(get).toHaveBeenCalledWith(`/firmwareProjects/${project}/runs/${run}/report`, expect.objectContaining({ params: { format: "pdf", draft: true }, responseType: "blob" }))
})

it("surfaces renderer errors returned as JSON blobs", async () => {
  const blob = new Blob()
  Object.defineProperty(blob, "text", { value: async () => JSON.stringify({ error: { message: "PDF 生成失败，请重试" } }) })
  expect(blob).toBeInstanceOf(Blob)
  expect(await blob.text()).toContain("PDF 生成失败")
  get.mockRejectedValue({ response: { data: blob } })
  await expect(FirmwareService.reportPDF(project, run)).rejects.toThrow("PDF 生成失败")
})
