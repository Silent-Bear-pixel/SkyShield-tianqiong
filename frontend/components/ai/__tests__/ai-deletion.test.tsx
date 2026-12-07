import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { AITaskDelete } from "../ai-task-delete"
import { BulkRecordDelete } from "../bulk-record-delete"

const fixture = vi.hoisted(() => ({ task: vi.fn(), records: vi.fn() }))
vi.mock("@/services/ai-deletion.service", () => ({ AIDeletionService: fixture }))
vi.mock("sonner", () => ({ toast: { success: vi.fn() } }))
describe("AI deletion controls", () => {
  beforeEach(() => vi.resetAllMocks())
  it.each([false, true])("requires confirmation and propagates vulnerability choice %s", async remove => {
    const done = vi.fn()
    fixture.task.mockResolvedValue({ items: [{ id: "12", ok: true, cleanupPending: true }] })
    render(<QueryClientProvider client={new QueryClient()}><AITaskDelete id="12" name="fixture" onDeleted={done} /></QueryClientProvider>)
    fireEvent.click(screen.getByRole("button", { name: "删除任务" }))
    const dialog = screen.getByRole("dialog")
    expect(fixture.task).not.toHaveBeenCalled()
    expect(within(dialog).getByRole("radio", { name: /^否/ })).toBeChecked()
    if (remove) fireEvent.click(within(dialog).getByRole("radio", { name: /^是/ }))
    fireEvent.click(within(dialog).getByRole("button", { name: "确认删除任务" }))
    await waitFor(() => expect(done).toHaveBeenCalledOnce())
    expect(fixture.task).toHaveBeenCalledExactlyOnceWith("12", remove)
  })
  it.each(["tool", "task_tool", "approval"] as const)("retains failed selections for %s batch retries", async kind => {
    const done = vi.fn()
    fixture.records.mockResolvedValueOnce({ items: [{ id: "1", ok: true }, { id: "2", ok: false, error: "运行仍在执行" }] }).mockResolvedValueOnce({ items: [{ id: "2", ok: true }] })
    render(<BulkRecordDelete kind={kind} ids={["1", "2"]} onDeleted={done} />)
    fireEvent.click(screen.getByRole("button", { name: "批量删除（2）" }))
    expect(fixture.records).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("button", { name: "确认删除" }))
    await screen.findByRole("alert")
    expect(done).toHaveBeenCalledWith(["1"])
    fireEvent.click(screen.getByRole("button", { name: "确认删除" }))
    await waitFor(() => expect(fixture.records).toHaveBeenLastCalledWith(kind, ["2"]))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  })
})
