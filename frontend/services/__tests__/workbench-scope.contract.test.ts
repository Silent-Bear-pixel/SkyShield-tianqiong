import { beforeEach, describe, expect, it, vi } from "vitest"
import { AITaskService } from "../ai-task.service"
import { AIToolExecutionService } from "../ai-tool-execution.service"
const fixture = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock("@/lib/api-client", () => ({ api: { get: fixture.get } }))
describe("workbench scope transport", () => {
  beforeEach(() => fixture.get.mockReset().mockResolvedValue({ data: {} }))
  it("binds task filters and tool list/detail to the same workbench", async () => {
    await AITaskService.list("", { workbenchKind: "code_audit" })
    expect(fixture.get).toHaveBeenLastCalledWith("/aiTasks", { params: { before: undefined, workbenchKind: "code_audit" } })
    await AIToolExecutionService.list("task", "source_read", "31", "code_audit")
    expect(fixture.get).toHaveBeenLastCalledWith("/aiTaskToolExecutions", { params: { q: "source_read", before: "31", workbenchKind: "code_audit" } })
    await AIToolExecutionService.get("task", "42", "code_audit")
    expect(fixture.get).toHaveBeenLastCalledWith("/aiTaskToolExecutions/42", { params: { workbenchKind: "code_audit" } })
  })
})
