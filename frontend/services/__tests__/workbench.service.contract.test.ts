import { beforeEach, describe, expect, it, vi } from "vitest"
import { WorkbenchService } from "../workbench.service"

const { get, post, remove } = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), remove: vi.fn() }))
vi.mock("@/lib/api-client", () => ({ api: { get, post, delete: remove } }))
const id = "00000000-0000-4000-8000-000000000001"
const dto = { id, name: `workbenchProjects/${id}`, displayName: "订单服务", organizationId: 3, organizationName: "集团", assetId: "71", kind: "code_audit", description: "", createdAt: "2026-11-19T00:00:00Z" }

describe("code audit transport", () => {
  beforeEach(() => { get.mockReset(); post.mockReset(); remove.mockReset() })
  it("passes overview scope and pagination to server aggregates", async () => {
    get.mockResolvedValue({ data: { projectCount: 21, findingCount: 42, projects: [] } })
    expect(await WorkbenchService.overview(2, 10, id)).toMatchObject({ projectCount: 21, findingCount: 42 })
    expect(get).toHaveBeenLastCalledWith("/workbenchOverview", { params: { page: 2, pageSize: 10, projectId: id } })
    await WorkbenchService.overview()
    expect(get).toHaveBeenLastCalledWith("/workbenchOverview", { params: { page: 1, pageSize: 20 } })
    get.mockClear()
    await expect(WorkbenchService.overview(1, 20, "../projects")).rejects.toThrow()
    expect(get).not.toHaveBeenCalled()
  })
  it("maps resource identity and business name at the service boundary", async () => {
    get.mockResolvedValue({ data: { projects: [dto], totalSize: 1 } })
    const data = await WorkbenchService.list(2)
    expect(get).toHaveBeenCalledWith("/workbenchProjects", { params: { page: 2, pageSize: 20 } })
    expect(data.projects[0]).toMatchObject({ name: "订单服务", resourceName: dto.name, organizationId: 3, assetId: "71" })
    post.mockResolvedValue({ data: dto })
    await WorkbenchService.create({ displayName: "订单服务", organizationId: 3, description: "" })
    expect(post).toHaveBeenLastCalledWith("/workbenchProjects", { displayName: "订单服务", organizationId: 3, description: "" })
  })
  it("uploads the file bytes using scoped multipart and binds task inputs", async () => {
    post.mockResolvedValue({ data: { id } })
    const file = new File(["zip"], "source.zip", { type: "application/zip" })
    await WorkbenchService.upload(id, file)
    expect(post.mock.calls[0][0]).toBe(`/workbenchProjects/${id}/revisions`)
    expect((post.mock.calls[0][1] as FormData).get("file")).toBe(file)
    const input = { revisionId: id, requestId: id, goal: "审计授权", workerCount: 3, maxTurns: 80, timeoutSeconds: 600, llmProfileIds: [] }
    await WorkbenchService.createRun(id, input)
    expect(post).toHaveBeenLastCalledWith(`/workbenchProjects/${id}/runs`, input)
  })
  it("rejects path injection and malformed resource responses", async () => {
    await expect(WorkbenchService.get("../tasks")).rejects.toThrow()
    await expect(WorkbenchService.findings(id, "../findings")).rejects.toThrow()
    expect(get).not.toHaveBeenCalled()
    get.mockResolvedValue({ data: { ...dto, name: "organizations/1" } })
    await expect(WorkbenchService.get(id)).rejects.toThrow("Invalid workbench project resource")
  })
  it("binds deletion and report reads to the selected project and run", async () => {
    remove.mockResolvedValue({ data: { id, files: 12, sourceBytes: 100 } })
    expect(await WorkbenchService.remove(id)).toMatchObject({ files: 12 })
    expect(remove).toHaveBeenCalledWith(`/workbenchProjects/${id}`)
    get.mockResolvedValue({ data: { filename: "report.md", markdown: "# 报告" } })
    await WorkbenchService.report(id, id)
    expect(get).toHaveBeenCalledWith(`/workbenchProjects/${id}/runs/${id}/report`)
    await expect(WorkbenchService.report(id, "../report")).rejects.toThrow()
  })

})
