import { beforeEach, describe, expect, it, vi } from "vitest"
import { chatWorkspaceAPI } from "../chat-workspace.service"

const fixture = vi.hoisted(() => ({ normal: vi.fn(), normalBatch: vi.fn(), audit: vi.fn(), auditBatch: vi.fn(), network: vi.fn(), networkBatch: vi.fn(), firmware: vi.fn(), firmwareBatch: vi.fn() }))
vi.mock("../artex-ai.service", () => ({ api: { deleteConversation: fixture.normal, deleteConversations: fixture.normalBatch } }))
vi.mock("../code-audit-chat.service", () => ({ codeAuditChatAPI: { deleteConversation: fixture.audit, deleteConversations: fixture.auditBatch } }))
vi.mock("../intranet-chat.service", () => ({ intranetChatAPI: { deleteConversation: fixture.network, deleteConversations: fixture.networkBatch } }))
vi.mock("../firmware-chat.service", () => ({ firmwareChatAPI: { deleteConversation: fixture.firmware, deleteConversations: fixture.firmwareBatch } }))
const normal = "11111111-1111-4111-8111-111111111111"

describe("shared conversation deletion dispatch", () => {
  beforeEach(() => { vi.resetAllMocks() })
  it("uses the correct resource for each conversation type", async () => {
    fixture.normal.mockResolvedValue({ items: [{ id: normal, ok: true }] })
    fixture.audit.mockResolvedValue({ items: [{ id: "42", ok: true }] })
    await chatWorkspaceAPI.deleteConversation!(normal)
    await chatWorkspaceAPI.deleteConversation!("42")
    expect(fixture.normal).toHaveBeenCalledExactlyOnceWith(normal, undefined)
    expect(fixture.audit).toHaveBeenCalledExactlyOnceWith("42", undefined)
  })
  it("preserves audit successes even if the ordinary batch fails", async () => {
    fixture.normalBatch.mockRejectedValue(new Error("ordinary unavailable"))
    fixture.auditBatch.mockResolvedValue({ items: [{ id: "42", ok: true }, { id: "43", ok: false, error: "无权限" }] })
    const result = await chatWorkspaceAPI.deleteConversations!([normal, "42", "43"])
    expect(result.items).toEqual([{ id: normal, ok: false, error: "ordinary unavailable" }, { id: "42", ok: true }, { id: "43", ok: false, error: "无权限" }])
    expect(fixture.normalBatch).toHaveBeenCalledWith([normal], undefined)
    expect(fixture.auditBatch).toHaveBeenCalledWith(["42", "43"], undefined)
  })
  it("does not send empty batches to the other backend", async () => {
    fixture.auditBatch.mockResolvedValue({ items: [{ id: "42", ok: true }] })
    expect(await chatWorkspaceAPI.deleteConversations!(["42"])).toEqual({ items: [{ id: "42", ok: true }] })
    expect(fixture.normalBatch).not.toHaveBeenCalled()
  })
  it("isolates intranet task IDs and keeps successful mixed deletions", async () => {
    fixture.normalBatch.mockResolvedValue({ items: [{ id: normal, ok: true }] })
    fixture.auditBatch.mockResolvedValue({ items: [{ id: "42", ok: true }] })
    fixture.networkBatch.mockResolvedValue({ items: [{ id: "intranet:42", ok: true }] })
    const result = await chatWorkspaceAPI.deleteConversations!([normal, "42", "intranet:42"])
    expect(result.items).toHaveLength(3)
    expect(fixture.networkBatch).toHaveBeenCalledExactlyOnceWith(["intranet:42"], undefined)
    expect(fixture.auditBatch).toHaveBeenCalledExactlyOnceWith(["42"], undefined)
  })

  it("keeps firmware IDs separate even when task numbers coincide", async () => {
    fixture.firmwareBatch.mockResolvedValue({ items: [{ id: "firmware:42", ok: true }] })
    fixture.auditBatch.mockResolvedValue({ items: [{ id: "42", ok: true }] })
    const result = await chatWorkspaceAPI.deleteConversations!(["firmware:42", "42"])
    expect(result.items).toHaveLength(2)
    expect(fixture.firmwareBatch).toHaveBeenCalledExactlyOnceWith(["firmware:42"], undefined)
    expect(fixture.auditBatch).toHaveBeenCalledExactlyOnceWith(["42"], undefined)
    expect(fixture.networkBatch).not.toHaveBeenCalled()
    expect(fixture.normalBatch).not.toHaveBeenCalled()
  })

})
