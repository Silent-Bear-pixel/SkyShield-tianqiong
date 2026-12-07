import { describe, expect, it, vi } from "vitest"
import { createSpaceSearchImportJob, runSpaceSearchImport, SpaceSearchImportError } from "../import-results"
import type { SpaceSearchImportInput, SpaceSearchImportPlan, SpaceSearchImportProgress, SpaceSearchPage, SpaceSearchProvider, SpaceSearchRecord } from "@/types/space-search.types"

const page = (number: number, provider: SpaceSearchProvider = "fofa"): SpaceSearchPage => ({
  provider, id: `${provider}-${number}`, name: `${provider}Searches/${number}`, query: "fixture", page: number, pageSize: 100, full: false, total: 205,
  hasNext: number < 3, createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 3600000).toISOString(),
  results: Array.from({ length: number === 3 ? 5 : 100 }, (_, rowId) => ({ rowId, importable: true } as SpaceSearchRecord)),
})
const plan = (provider: SpaceSearchProvider = "fofa"): SpaceSearchImportPlan => ({ provider, all: true, count: 205, query: { query: "fixture", page: 1, pageSize: 100, full: false }, pages: new Map([[1, page(1, provider)]]), selected: new Map() })
const sync = (input: SpaceSearchImportInput) => Promise.resolve({ importedRows: input.rows.length, failedRows: 0, assetCount: input.rows.length + 1, errors: [], results: input.rows.map(rowId => ({ rowId, targetId: 1, assetIds: ["shared", `${input.searchId}-${rowId}`], warnings: [], reused: false })) })

describe("cross-page space search sync", () => {
  it.each(["fofa", "hunter", "shodan"] as const)("syncs all 205 %s results including unloaded pages, with global asset deduplication", async provider => {
    const search = vi.fn(async ({ page: number }: { page: number }) => page(number, provider))
    const write = vi.fn(sync)
    const job = createSpaceSearchImportJob(plan(provider), { organizationId: 7 })
    const result = await runSpaceSearchImport(job, { search, sync: write, stopped: () => false, onProgress: vi.fn() })
    expect(search.mock.calls.map(([input]) => input.page)).toEqual([2, 3])
    expect(write.mock.calls.map(([input]) => [input.searchId, input.rows.length, input.organizationId])).toEqual([[`${provider}-1`, 100, 7], [`${provider}-2`, 100, 7], [`${provider}-3`, 5, 7]])
    expect(result.status).toBe("completed")
    expect(result.summary).toMatchObject({ importedRows: 205, assetCount: 206, completedPages: 3, processedRows: 205 })
  })

  it("syncs explicit cross-page selections against their own snapshots without querying more pages", async () => {
    const selection = plan()
    selection.all = false; selection.count = 2
    selection.pages.set(3, page(3))
    selection.selected = new Map([[1, [0]], [3, [0]]])
    const search = vi.fn(); const write = vi.fn(sync)
    await runSpaceSearchImport(createSpaceSearchImportJob(selection, { organizationId: 7, targetId: 3 }), { search, sync: write, stopped: () => false, onProgress: vi.fn() })
    expect(search).not.toHaveBeenCalled()
    expect(write.mock.calls.map(([input]) => input)).toEqual([{ searchId: "fofa-1", rows: [0], organizationId: 7, targetId: 3 }, { searchId: "fofa-3", rows: [0], organizationId: 7, targetId: 3 }])
  })

  it("honors page overrides, skips invalid rows, and still visits remaining pages", async () => {
    const selection = plan()
    selection.selected.set(1, [])
    const second = page(2); second.results[0].importable = false
    selection.pages.set(2, second)
    const write = vi.fn(sync)
    const result = await runSpaceSearchImport(createSpaceSearchImportJob(selection, { organizationId: 7 }), { search: async ({ page: number }) => page(number), sync: write, stopped: () => false, onProgress: vi.fn() })
    expect(write.mock.calls.map(([input]) => input.searchId)).toEqual(["fofa-2", "fofa-3"])
    expect(result.summary).toMatchObject({ importedRows: 104, skippedRows: 101, completedPages: 3 })
  })

  it("stops after the current import and resumes without repeating completed pages", async () => {
    const job = createSpaceSearchImportJob(plan(), { organizationId: 7 })
    let stopped = false
    const search = vi.fn(async ({ page: number }: { page: number }) => page(number))
    const write = vi.fn(async (input: SpaceSearchImportInput) => { stopped = true; return sync(input) })
    const io = { search, sync: write, stopped: () => stopped, onProgress: vi.fn() }
    expect((await runSpaceSearchImport(job, io)).status).toBe("stopped")
    expect(search).not.toHaveBeenCalled()
    stopped = false; write.mockImplementation(sync)
    const result = await runSpaceSearchImport(job, io)
    expect(result.summary.importedRows).toBe(205)
    expect(write.mock.calls.map(([input]) => input.searchId)).toEqual(["fofa-1", "fofa-2", "fofa-3"])
  })

  it("retains progress on a failed import and reuses the uncertain page snapshot on explicit resume", async () => {
    const job = createSpaceSearchImportJob(plan(), { organizationId: 7 })
    const search = vi.fn(async ({ page: number }: { page: number }) => page(number))
    const write = vi.fn(sync).mockImplementationOnce(sync).mockRejectedValueOnce(new Error("connection lost"))
    const updates: SpaceSearchImportProgress[] = []
    const io = { search, sync: write, stopped: () => false, onProgress: (value: SpaceSearchImportProgress) => updates.push(value) }
    await expect(runSpaceSearchImport(job, io)).rejects.toThrow("connection lost")
    expect(updates.at(-1)).toMatchObject({ status: "failed", summary: { importedRows: 100, completedPages: 1 } })
    expect(write).toHaveBeenCalledTimes(2)
    const resumed = await runSpaceSearchImport(job, io)
    expect(search.mock.calls.map(([input]) => input.page)).toEqual([2, 3])
    expect(write.mock.calls.map(([input]) => input.searchId)).toEqual(["fofa-1", "fofa-2", "fofa-2", "fofa-3"])
    expect(resumed.summary.importedRows).toBe(205)
  })

  it("does not import a fetched page after the workspace is stopped or changes account", async () => {
    const selection = plan(); selection.pages.clear()
    let stopped = false
    const write = vi.fn(sync)
    const result = await runSpaceSearchImport(createSpaceSearchImportJob(selection, { organizationId: 7 }), { search: async () => { stopped = true; return page(1) }, sync: write, stopped: () => stopped, onProgress: vi.fn() })
    expect(result.status).toBe("stopped")
    expect(write).not.toHaveBeenCalled()
  })

  it("never refreshes an expired explicit selection into different row positions", async () => {
    const selection = plan(); selection.all = false; selection.count = 1; selection.selected.set(1, [0]); selection.pages.get(1)!.expiresAt = "2020-01-01T00:00:00Z"
    const search = vi.fn(); const write = vi.fn(sync)
    await expect(runSpaceSearchImport(createSpaceSearchImportJob(selection, { organizationId: 7 }), { search, sync: write, stopped: () => false, onProgress: vi.fn() })).rejects.toEqual(new SpaceSearchImportError("expiredSnapshot"))
    expect(search).not.toHaveBeenCalled(); expect(write).not.toHaveBeenCalled()
  })

  it.each([0, 2])("retains progress and requeries an incomplete provider page with %s rows on resume", async length => {
    const updates: SpaceSearchImportProgress[] = []
    const incomplete = page(2); incomplete.results = incomplete.results.slice(0, length); incomplete.hasNext = false
    const search = vi.fn(async ({ page: number }: { page: number }) => page(number)).mockResolvedValueOnce(incomplete)
    const write = vi.fn(sync)
    const job = createSpaceSearchImportJob(plan(), { organizationId: 7 })
    const io = { search, sync: write, stopped: () => false, onProgress: (value: SpaceSearchImportProgress) => updates.push(value) }
    await expect(runSpaceSearchImport(job, io)).rejects.toEqual(new SpaceSearchImportError("incompletePage"))
    expect(updates.at(-1)).toMatchObject({ status: "failed", summary: { importedRows: 100 } })
    const resumed = await runSpaceSearchImport(job, io)
    expect(resumed.summary.importedRows).toBe(205)
    expect(search.mock.calls.map(([input]) => input.page)).toEqual([2, 2, 3])
    expect(write.mock.calls.map(([input]) => input.searchId)).toEqual(["fofa-1", "fofa-2", "fofa-3"])
  })
})
