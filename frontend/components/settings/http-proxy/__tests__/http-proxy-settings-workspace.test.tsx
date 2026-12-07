import { beforeEach, describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { NextIntlClientProvider } from "next-intl"
import messages from "@/messages/zh.json"
import { HTTPProxySettingsWorkspace } from "../http-proxy-settings-workspace"

vi.unmock("next-intl")

const fixture = vi.hoisted(() => ({ query: vi.fn(), save: vi.fn(), clear: vi.fn(), refresh: vi.fn() }))
vi.mock("@/hooks/use-http-proxy-settings", () => ({
  useHTTPProxySettings: fixture.query,
  useUpdateHTTPProxySettings: () => ({ mutateAsync: fixture.save, isPending: false }),
  useClearHTTPProxySettings: () => ({ mutateAsync: fixture.clear, isPending: false }),
}))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
const base = {
  name: "admin/system/httpProxy/current", enabled: true, configured: true, updatedAt: "2026-12-02T00:00:00Z",
  proxies: [
    { id: "first", address: "http://proxy-a.example:8080", state: "healthy", attempts: 10, successes: 9, failures: 1, latencyMs: 41.5, inFlight: 0, lastUsedAt: null, cooldownUntil: null },
    { id: "second", address: "http://proxy-b.example:8080", state: "unmeasured", attempts: 0, successes: 0, failures: 0, latencyMs: 0, inFlight: 0, lastUsedAt: null, cooldownUntil: null },
  ],
}
function page() { return <NextIntlClientProvider locale="zh" messages={messages}><HTTPProxySettingsWorkspace /></NextIntlClientProvider> }

describe("HTTP proxy pool settings", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fixture.query.mockReturnValue({ data: base, refetch: fixture.refresh, isFetching: false })
    fixture.save.mockResolvedValue(base)
    fixture.clear.mockResolvedValue({ ...base, enabled: false, configured: false, proxies: [] })
  })
  it("pastes multiple lines and saves additions with selected retained entries", async () => {
    render(page())
    fireEvent.change(screen.getByRole("textbox", { name: "批量添加代理地址" }), { target: { value: "http://new-a.example:8080\r\n\nhttps://user:secret@new-b.example:8443\n" } })
    fireEvent.click(screen.getByRole("button", { name: "移除代理 http://proxy-a.example:8080" }))
    expect(screen.getByText("待移除")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "保存设置" }))
    await waitFor(() => expect(fixture.save).toHaveBeenCalledWith({ enabled: true, proxyUrls: ["http://new-a.example:8080", "https://user:secret@new-b.example:8443"], retainProxyIds: ["second"] }))
    await waitFor(() => expect(screen.getByRole("textbox")).toHaveValue(""))
  })
  it("keeps unsaved edits during quality polling and supports undo", () => {
    const { rerender } = render(page())
    fireEvent.click(screen.getByRole("switch", { name: "启用系统 HTTP 代理" }))
    fireEvent.click(screen.getByRole("button", { name: "移除代理 http://proxy-a.example:8080" }))
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "http://new.example:8080" } })
    fixture.query.mockReturnValue({ data: { ...base, proxies: base.proxies.map(p => ({ ...p, attempts: 20 })) }, refetch: fixture.refresh })
    rerender(page())
    expect(screen.getByRole("switch")).not.toBeChecked()
    expect(screen.getByRole("textbox")).toHaveValue("http://new.example:8080")
    expect(screen.getByText("待移除")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "撤销移除 http://proxy-a.example:8080" }))
    expect(screen.queryByText("待移除")).not.toBeInTheDocument()
  })
  it("shows measured quality and rejects invalid input without sending a partial batch", () => {
    render(page())
    expect(screen.getByText("90.0% (9/10)")).toBeInTheDocument()
    expect(screen.getByText("42 ms")).toBeInTheDocument()
    expect(screen.getByText("待采样")).toBeInTheDocument()
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "http://valid.example:8080\nsocks5://invalid.example:1080" } })
    fireEvent.click(screen.getByRole("button", { name: "保存设置" }))
    expect(screen.getByRole("alert")).toHaveTextContent("第 2 行")
    expect(fixture.save).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("button", { name: "刷新质量" }))
    expect(fixture.refresh).toHaveBeenCalledOnce()
  })
  it("allows disabling an empty pool and prevents enabling it", async () => {
    fixture.query.mockReturnValue({ data: { ...base, enabled: false, configured: false, proxies: [] }, refetch: fixture.refresh })
    render(page())
    expect(screen.getByText("尚未保存代理地址。")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("switch"))
    fireEvent.click(screen.getByRole("button", { name: "保存设置" }))
    expect(screen.getByRole("alert")).toHaveTextContent("至少保留或添加一个")
    expect(fixture.save).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("switch"))
    fireEvent.click(screen.getByRole("button", { name: "保存设置" }))
    await waitFor(() => expect(fixture.save).toHaveBeenCalledWith({ enabled: false, proxyUrls: [], retainProxyIds: [] }))
  })
})
