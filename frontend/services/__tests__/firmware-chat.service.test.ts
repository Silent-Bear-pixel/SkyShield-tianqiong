import { beforeEach, describe, expect, it, vi } from "vitest"
import { firmwareChatAPI } from "../firmware-chat.service"
import { FirmwareService } from "../firmware.service"

const fixture = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), remove: vi.fn(), task: vi.fn() }))
vi.mock("@/lib/api-client", () => ({ api: { get: fixture.get, post: fixture.post, delete: fixture.remove }, getErrorMessage: (error: Error) => error.message }))
vi.mock("../artex-ai.service", () => ({ api: {} }))
vi.mock("../ai-task.service", () => ({ AITaskService: { get: fixture.task } }))
const project = "11111111-1111-4111-8111-111111111111"
const image = "22222222-2222-4222-8222-222222222222"

describe("firmware chat and upload boundaries", () => {
  beforeEach(() => {
    vi.resetAllMocks()
    fixture.get.mockResolvedValue({ data: {} })
    fixture.post.mockResolvedValue({ data: { taskId: "42" } })
    fixture.task.mockResolvedValue({ id: "42", workbenchKind: "firmware_audit", displayName: "固件分析", llmProfileIds: [] })
  })
  it("binds the exact image and namespaces a conversation without budgeting fields", async () => {
    await expect(firmwareChatAPI.createConversation("firmware_audit", "分析固件", "model", { projectId: project, revisionId: image, requestId: project })).resolves.toMatchObject({ id: "firmware:42", agent_key: "firmware_audit" })
    expect(fixture.post).toHaveBeenCalledExactlyOnceWith(`/firmwareProjects/${project}/runs`, { conversation: true, imageId: image, requestId: project, goal: "分析固件", llmProfileIds: ["model"] })
    await expect(firmwareChatAPI.createConversation("firmware_audit", "缺镜像", undefined, { projectId: project, revisionId: "", requestId: project })).rejects.toThrow("选择固件项目")
  })
  it("checks workbench membership before sending or stopping", async () => {
    await firmwareChatAPI.sendConversationMessage("firmware:42:3", "继续分析")
    expect(fixture.get).toHaveBeenCalledWith("/firmwareConversations/42")
    expect(fixture.post).toHaveBeenCalledExactlyOnceWith("/aiTasks/42/mainChat", { message: "继续分析", segment: 3 })
    fixture.task.mockResolvedValue({ id: "42", workbenchKind: "code_audit" })
    await expect(firmwareChatAPI.stopConversation("firmware:42")).rejects.toThrow("不属于固件")
    await expect(firmwareChatAPI.sendConversationMessage("intranet:42", "继续")).rejects.toThrow("无效")
    expect(fixture.post).toHaveBeenCalledTimes(1)
  })
  it("deletes only the conversation resource", async () => {
    await firmwareChatAPI.deleteConversation!("firmware:42")
    expect(fixture.remove).toHaveBeenCalledExactlyOnceWith("/firmwareConversations/42", { params: { deleteVulnerabilities: false } })
    expect(fixture.post).not.toHaveBeenCalled()
  })
  it("rejects invalid uploads and leaves the multipart boundary to the browser", async () => {
    await expect(FirmwareService.upload(project, new File([], "empty.bin"))).rejects.toThrow("2 GiB")
    await expect(FirmwareService.upload("../escape", new File(["firmware"], "a.bin"))).rejects.toThrow("资源 ID")
    const file = new File(["firmware"], "camera.bin")
    await FirmwareService.upload(project, file)
    const [path, body, config] = fixture.post.mock.calls[0]
    expect(path).toBe(`/firmwareProjects/${project}/images`)
    expect(body.get("file")).toBe(file)
    expect(config.headers).toHaveProperty("Content-Type", undefined)
  })
  it("rejects fabricated conversation resource names", async () => {
    fixture.get.mockResolvedValue({ data: { conversations: [{ id: "42", name: "intranetConversations/42" }], nextBefore: "" } })
    await expect(firmwareChatAPI.conversations()).rejects.toThrow("对话资源")
  })
})
