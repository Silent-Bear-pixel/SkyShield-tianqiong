import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, expect, it, vi } from "vitest"
import { CodeAuditCreateDialog } from "./code-audit-create-dialog"
const fixture = vi.hoisted(() => ({ create: vi.fn() }))
vi.mock("@/hooks/use-workbench", () => ({
  useWorkbenchProjects: () => ({ data: { projects: [{ id: "project", name: "订单项目", organizationName: "测试组织" }], totalSize: 1 } }),
  useWorkbenchRevisions: () => ({ data: { revisions: [{ id: "revision", displayName: "source.zip", sha256: "a".repeat(64) }], totalSize: 1 } }),
  useWorkbenchMutations: () => ({ run: { mutateAsync: fixture.create } }),
}))
vi.mock("sonner", () => ({ toast: { error: vi.fn() } }))
beforeEach(() => { fixture.create.mockReset() })
it("creates a draft bound to the chosen project and revision, then opens its conversation", async () => {
  fixture.create.mockResolvedValue({ taskId: "42" })
  const created = vi.fn()
  render(<CodeAuditCreateDialog conversation onCreated={created} />)
  fireEvent.click(screen.getByRole("button", { name: "新建对话" }))
  const dialog = screen.getByRole("dialog")
  expect(within(dialog).getByRole("button", { name: "新建对话" })).toBeDisabled()
  fireEvent.change(within(dialog).getByLabelText("源码项目"), { target: { value: "project" } })
  fireEvent.change(within(dialog).getByLabelText("源码版本"), { target: { value: "revision" } })
  fireEvent.click(within(dialog).getByRole("button", { name: "新建对话" }))
  await waitFor(() => expect(created).toHaveBeenCalledWith("42"))
  expect(fixture.create).toHaveBeenCalledWith({ id: "project", input: expect.objectContaining({ conversation: true, maxTurns: 0, timeoutSeconds: 0, revisionId: "revision", requestId: expect.any(String) }) })
})
it("creates tasks without enabling a conversation entry", async () => {
  fixture.create.mockResolvedValue({ taskId: "42" })
  const created = vi.fn()
  render(<CodeAuditCreateDialog onCreated={created} />)
  fireEvent.click(screen.getByRole("button", { name: "新建审计任务" }))
  const dialog = screen.getByRole("dialog")
  fireEvent.change(within(dialog).getByLabelText("源码项目"), { target: { value: "project" } })
  fireEvent.change(within(dialog).getByLabelText("源码版本"), { target: { value: "revision" } })
  fireEvent.click(within(dialog).getByRole("button", { name: "新建审计任务" }))
  await waitFor(() => expect(created).toHaveBeenCalledWith("42"))
  expect(fixture.create.mock.calls[0][0].input).toMatchObject({ maxTurns: 0, timeoutSeconds: 0 })
  expect(fixture.create.mock.calls[0][0].input.conversation).toBeUndefined()
})
