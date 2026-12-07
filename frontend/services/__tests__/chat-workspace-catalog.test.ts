import { beforeEach, describe, expect, it, vi } from "vitest"
import { chatWorkspaceAPI } from "../chat-workspace.service"

const fixture = vi.hoisted(() => ({ agents: vi.fn() }))
vi.mock("../artex-ai.service", () => ({ api: { agents: fixture.agents } }))
vi.mock("../code-audit-chat.service", () => ({ codeAuditChatAPI: {} }))

describe("shared chat Agent catalog", () => {
  beforeEach(() => vi.resetAllMocks())
  it("uses the backend code audit identity and its disabled state without replacing it", async () => {
    const row = { id: "code_audit", key: "code_audit", name: "代码审计", enabled: false, max_turns: 99, llm_profile_id: "profile" }
    fixture.agents.mockResolvedValue([row])
    expect(await chatWorkspaceAPI.agents()).toEqual([row])
  })
  it("does not fabricate an enabled Agent when it is absent from the catalog", async () => {
    fixture.agents.mockResolvedValue([])
    expect(await chatWorkspaceAPI.agents()).toEqual([])
  })
})
