import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import type { SpaceSearchRecord, SpaceSearchPage, SpaceSearchImportPlan } from "@/types/space-search.types"
import { SpaceSearchWorkspace } from "../space-search-workspace"

const state = vi.hoisted(() => ({ userId: 9, search: vi.fn(), reset: vi.fn() }))
vi.mock("@/hooks/use-space-search", () => ({ useSpaceSearch: () => ({
  userId: state.userId,
  settings: { data: { name: "fofaSettings/current", configured: true, canManage: false, canSearch: true, email: "", updatedAt: null }, isPending: false, error: null },
  search: { mutateAsync: state.search, reset: state.reset, isPending: false },
}) }))
vi.mock("@/components/shared/loading/content-handoff", () => ({ ContentHandoff: ({ children }: { children: React.ReactNode }) => children }))
vi.mock("../space-search-settings-dialog", () => ({ SpaceSearchSettingsDialog: () => null }))
vi.mock("../space-search-import-dialog", () => ({ SpaceSearchImportDialog: ({ open, plan }: { open: boolean; plan: SpaceSearchImportPlan }) => open ? <div role="dialog">{JSON.stringify({ all: plan.all, selected: [...plan.selected], count: plan.count })}</div> : null }))

const row = (host: string, rowId = 0, valid = true): SpaceSearchRecord => ({ rowId, host, ip: "192.0.2.1", port: 443, protocol: "https", domain: "example.com", title: "fixture", server: "nginx", country: "", countryName: "", region: "", city: "", icp: "", baseProtocol: "tcp", url: host, hostname: "api.example.com", target: "api.example.com", importable: valid, importError: valid ? "" : "invalid fixture" })
const page = (number: number): SpaceSearchPage => ({ provider: "fofa", id: `snapshot-${number}`, name: `fofaSearches/snapshot-${number}`, query: "fixture", page: number, pageSize: 50, full: false, total: 51, results: number === 1 ? [row("https://first.example.com"), row("https://invalid.example.com", 1, false)] : [row("https://second.example.com")], hasNext: number === 1, createdAt: "2026-10-30T00:00:00Z", expiresAt: "2026-10-30T01:00:00Z" })

describe("FOFA explicit search and page selection", () => {
  beforeEach(() => {
    state.userId = 9
    state.search.mockReset()
    state.reset.mockReset()
    state.search.mockImplementation(async (input: { page: number }) => page(input.page))
  })

  it("queries only on explicit actions and retains selections by page when navigating cached results", async () => {
    render(<SpaceSearchWorkspace />)
    expect(state.search).not.toHaveBeenCalled()
    fireEvent.change(screen.getByRole("textbox", { name: /^query/ }), { target: { value: 'domain="example.com"' } })
    fireEvent.focus(window)
    expect(state.search).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("button", { name: "search" }))
    await screen.findByText("https://first.example.com")
    expect(state.search).toHaveBeenCalledTimes(1)
    const invalid = screen.getByRole("checkbox", { name: 'selectRow:{"number":2}' })
    expect(invalid).toHaveAttribute("aria-disabled", "true")
    fireEvent.click(invalid)
    expect(screen.getByRole("button", { name: 'syncSelected:{"count":0}' })).toBeDisabled()
    fireEvent.click(screen.getByRole("checkbox", { name: 'selectRow:{"number":1}' }))
    expect(screen.getByRole("button", { name: 'syncSelected:{"count":1}' })).toBeEnabled()
    fireEvent.click(screen.getByRole("button", { name: "next" }))
    await screen.findByText("https://second.example.com")
    expect(screen.getByRole("button", { name: 'syncSelected:{"count":1}' })).toBeEnabled()
    expect(screen.getByRole("checkbox", { name: 'selectRow:{"number":1}' })).not.toBeChecked()
    fireEvent.click(screen.getByRole("button", { name: "selectCurrentPage" }))
    expect(screen.getByRole("button", { name: 'syncSelected:{"count":2}' })).toBeEnabled()
    fireEvent.click(screen.getByRole("button", { name: "previous" }))
    await screen.findByText("https://first.example.com")
    expect(state.search).toHaveBeenCalledTimes(2)
    expect(screen.getByRole("checkbox", { name: 'selectRow:{"number":1}' })).toBeChecked()
    fireEvent.click(screen.getByRole("button", { name: 'syncSelected:{"count":2}' }))
    expect(screen.getByRole("dialog")).toHaveTextContent('"selected":[[1,[0]],[2,[0]]]')
  })

  it("selects every query page without fetching until sync and preserves individual deselections", async () => {
    render(<SpaceSearchWorkspace />)
    fireEvent.change(screen.getByRole("textbox", { name: /^query/ }), { target: { value: "fixture" } })
    fireEvent.click(screen.getByRole("button", { name: "search" }))
    await screen.findByText("https://first.example.com")
    fireEvent.click(screen.getByRole("button", { name: 'selectAllResults:{"count":51}' }))
    expect(state.search).toHaveBeenCalledTimes(1)
    expect(screen.getByRole("checkbox", { name: 'selectRow:{"number":1}' })).toBeChecked()
    fireEvent.click(screen.getByRole("button", { name: "next" }))
    await screen.findByText("https://second.example.com")
    expect(screen.getByRole("checkbox", { name: 'selectRow:{"number":1}' })).toBeChecked()
    fireEvent.click(screen.getByRole("checkbox", { name: 'selectRow:{"number":1}' }))
    fireEvent.click(screen.getByRole("button", { name: 'syncSelected:{"count":49}' }))
    expect(screen.getByRole("dialog")).toHaveTextContent('"all":true,"selected":[[2,[]]]')
    expect(state.search).toHaveBeenCalledTimes(2)
  })

  it("opens full-query sync without requiring manual row selection or extra search requests", async () => {
    render(<SpaceSearchWorkspace />)
    fireEvent.change(screen.getByRole("textbox", { name: /^query/ }), { target: { value: "fixture" } })
    fireEvent.click(screen.getByRole("button", { name: "search" }))
    await screen.findByText("https://first.example.com")
    fireEvent.click(screen.getByRole("button", { name: 'syncAllResults:{"count":51}' }))
    expect(screen.getByRole("dialog")).toHaveTextContent('{"all":true,"selected":[],"count":51}')
    expect(state.search).toHaveBeenCalledTimes(1)
  })

  it("does not submit stale page rows after a new query fails", async () => {
    render(<SpaceSearchWorkspace />)
    const input = screen.getByRole("textbox", { name: /^query/ })
    fireEvent.change(input, { target: { value: "first-query" } })
    fireEvent.click(screen.getByRole("button", { name: "search" }))
    await screen.findByText("https://first.example.com")
    fireEvent.click(screen.getByRole("checkbox", { name: 'selectRow:{"number":1}' }))
    state.search.mockRejectedValueOnce(new Error("fixture error"))
    fireEvent.change(input, { target: { value: "second-query" } })
    fireEvent.click(screen.getByRole("button", { name: "search" }))
    await screen.findByRole("alert")
    expect(screen.queryByText("https://first.example.com")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /^syncSelected:/ })).not.toBeInTheDocument()
  })

  it("discards an in-flight result when the authenticated account changes", async () => {
    let finish: (value: SpaceSearchPage) => void = () => undefined
    state.search.mockImplementationOnce(() => new Promise<SpaceSearchPage>(resolve => { finish = resolve }))
    const view = render(<SpaceSearchWorkspace />)
    fireEvent.change(screen.getByRole("textbox", { name: /^query/ }), { target: { value: "fixture" } })
    fireEvent.click(screen.getByRole("button", { name: "search" }))
    await waitFor(() => expect(state.search).toHaveBeenCalledTimes(1))
    state.userId = 10
    view.rerender(<SpaceSearchWorkspace />)
    await act(async () => { finish(page(1)) })
    expect(screen.queryByText("https://first.example.com")).not.toBeInTheDocument()
    expect(screen.getByRole("textbox", { name: /^query/ })).toHaveValue("")
  })

  it("discards pending results and selections when switching providers without querying", async () => {
    let finish: (value: SpaceSearchPage) => void = () => undefined
    state.search.mockImplementationOnce(() => new Promise<SpaceSearchPage>(resolve => { finish = resolve }))
    render(<SpaceSearchWorkspace />)
    fireEvent.change(screen.getByRole("textbox", { name: /^query/ }), { target: { value: "fixture" } })
    fireEvent.click(screen.getByRole("button", { name: "search" }))
    await waitFor(() => expect(state.search).toHaveBeenCalledTimes(1))
    fireEvent.click(screen.getByRole("tab", { name: "providers.hunter" }))
    await act(async () => { finish(page(1)) })
    expect(screen.queryByText("https://first.example.com")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /^syncSelected:/ })).not.toBeInTheDocument()
    expect(screen.getByRole("textbox", { name: /^query/ })).toHaveValue("")
    expect(state.search).toHaveBeenCalledTimes(1)
  })

  it("uses Shodan native pagination and omits FOFA-only history controls", async () => {
    render(<SpaceSearchWorkspace />)
    fireEvent.click(screen.getByRole("tab", { name: "providers.shodan" }))
    expect(screen.queryByRole("checkbox", { name: "fullHistory" })).not.toBeInTheDocument()
    fireEvent.change(screen.getByRole("textbox", { name: /^query/ }), { target: { value: "hostname:example.com" } })
    fireEvent.click(screen.getByRole("button", { name: "search" }))
    await waitFor(() => expect(state.search).toHaveBeenCalledWith({ query: "hostname:example.com", page: 1, pageSize: 100, full: false }))
  })
})
