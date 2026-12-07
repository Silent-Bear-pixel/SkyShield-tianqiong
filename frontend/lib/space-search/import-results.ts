import type { SpaceSearchImportInput, SpaceSearchImportPlan, SpaceSearchImportProgress, SpaceSearchImportResult, SpaceSearchImportSummary, SpaceSearchInput, SpaceSearchPage } from "@/types/space-search.types"

export class SpaceSearchImportError extends Error {
  constructor(public readonly reason: "expiredSnapshot" | "incompletePage" | "mismatchedPage") { super(reason) }
}

export interface SpaceSearchImportJob {
  plan: SpaceSearchImportPlan
  destination: { organizationId: number; targetId?: number }
  pageNumbers: number[]
  cursor: number
  pendingPage?: SpaceSearchPage
  importAttempted: boolean
  complete: boolean
  assets: Set<string>
  summary: SpaceSearchImportSummary
}

export function createSpaceSearchImportJob(plan: SpaceSearchImportPlan, destination: SpaceSearchImportJob["destination"]): SpaceSearchImportJob {
  const pageNumbers = [...plan.selected].filter(([, rows]) => rows.length).map(([page]) => page).sort((a, b) => a - b)
  return {
    plan, destination, pageNumbers, cursor: plan.all ? 1 : 0, importAttempted: false, complete: false, assets: new Set(),
    summary: { importedRows: 0, failedRows: 0, assetCount: 0, skippedRows: 0, processedRows: 0, totalRows: plan.all ? [...plan.pages.values()].reduce((total, page) => Math.max(total, page.total), 0) : plan.count, completedPages: 0, warnings: [], errors: [] },
  }
}

interface ImportIO {
  search: (input: SpaceSearchInput) => Promise<SpaceSearchPage>
  sync: (input: SpaceSearchImportInput) => Promise<SpaceSearchImportResult>
  stopped: () => boolean
  onProgress: (progress: SpaceSearchImportProgress) => void
  onPage?: (page: SpaceSearchPage) => void
  now?: () => number
}

// Process one provider page at a time. A failed/uncertain import keeps the same
// snapshot for an explicit resume, using the server's per-row idempotency ledger.
export async function runSpaceSearchImport(job: SpaceSearchImportJob, io: ImportIO): Promise<SpaceSearchImportProgress> {
  let phase: SpaceSearchImportProgress["phase"] = "syncing"
  let number = job.plan.all ? job.cursor : job.pageNumbers[job.cursor] ?? 1
  const progress = (status: SpaceSearchImportProgress["status"]) => {
    const value = { status, phase, page: number, summary: { ...job.summary, warnings: [...job.summary.warnings], errors: [...job.summary.errors] } }
    io.onProgress(value)
    return value
  }
  try {
    while (!job.complete) {
      if (io.stopped()) return progress("stopped")
      number = job.plan.all ? job.cursor : job.pageNumbers[job.cursor]
      if (!number) { job.complete = true; break }
      let page = job.pendingPage ?? job.plan.pages.get(number)
      let fetched = false
      if (page && Date.parse(page.expiresAt) <= (io.now?.() ?? Date.now())) {
        if (!job.plan.all || job.plan.selected.has(number) || job.importAttempted) throw new SpaceSearchImportError("expiredSnapshot")
        page = undefined
      }
      if (!page) {
        if (!job.plan.all) throw new SpaceSearchImportError("expiredSnapshot")
        phase = "searching"; progress("running")
        page = await io.search({ ...job.plan.query, page: number })
        // Persist the pending snapshot before checking stop so a resume does not
        // spend another provider query for the page that already arrived.
        job.pendingPage = page
        fetched = true
      }
      if (page.provider !== job.plan.provider || page.page !== number || page.query !== job.plan.query.query || page.pageSize !== job.plan.query.pageSize || page.full !== job.plan.query.full) {
        job.pendingPage = undefined; job.plan.pages.delete(number)
        throw new SpaceSearchImportError("mismatchedPage")
      }
      job.pendingPage = page
      if (job.plan.all) job.summary.totalRows = Math.max(job.summary.totalRows, page.total)
      const offset = (number - 1) * page.pageSize
      const expected = Math.max(0, Math.min(page.pageSize, page.total - offset))
      if (job.plan.all && (page.results.length < expected || !page.hasNext && offset + page.results.length < page.total)) {
        // A retry must query this incomplete page again, without re-importing
        // completed pages or silently treating a provider cutoff as success.
        job.pendingPage = undefined; job.plan.pages.delete(number)
        throw new SpaceSearchImportError("incompletePage")
      }
      if (fetched) { job.plan.pages.set(number, page); io.onPage?.(page) }
      if (io.stopped()) return progress("stopped")
      const chosen = job.plan.selected.get(number)
      const rows = page.results.filter(row => row.importable && (chosen ? chosen.includes(row.rowId) : job.plan.all)).map(row => row.rowId)
      if (rows.length) {
        phase = "syncing"; progress("running")
        job.importAttempted = true
        const result = await io.sync({ searchId: page.id, rows, ...job.destination })
        job.summary.importedRows += result.importedRows
        job.summary.failedRows += result.failedRows
        for (const item of result.results) {
          for (const id of item.assetIds) job.assets.add(id)
          for (const warning of item.warnings) if (!job.summary.warnings.includes(warning)) job.summary.warnings.push(warning)
        }
        job.summary.assetCount = job.assets.size
        job.summary.errors.push(...result.errors.map(error => ({ ...error, page: number })))
      }
      const processed = job.plan.all ? page.results.length : chosen?.length ?? 0
      job.summary.processedRows += processed
      job.summary.skippedRows += Math.max(0, processed - rows.length)
      job.summary.completedPages += 1
      job.cursor += 1
      job.pendingPage = undefined
      job.importAttempted = false
      job.complete = job.plan.all ? !page.hasNext : job.cursor >= job.pageNumbers.length
      progress(job.complete ? "completed" : "running")
    }
    return progress("completed")
  } catch (error) {
    progress("failed")
    throw error
  }
}
