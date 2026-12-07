"use client"

import * as React from "react"
import Link from "next/link"
import { useLocale, useTranslations } from "next-intl"
import { AppErrorState } from "@/components/shared/feedback/app-error-state"
import { ContentHandoff } from "@/components/shared/loading/content-handoff"
import { getLoadingStructureSlotAttributes } from "@/components/shared/loading/loading-owner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs"
import { useSpaceSearch } from "@/hooks/use-space-search"
import { normalizeError } from "@/lib/errors/normalize-error"
import { getErrorMessage, getErrorResponseData } from "@/lib/response-parser"
import type { SpaceSearchProvider, SpaceSearchImportPlan, SpaceSearchImportProgress, SpaceSearchInput, SpaceSearchPage } from "@/types/space-search.types"
import { SpaceSearchImportDialog } from "./space-search-import-dialog"
import { SpaceSearchResultsTable } from "./space-search-results-table"
import { SpaceSearchSettingsDialog } from "./space-search-settings-dialog"
import { SpaceSearchQueryForm } from "./space-search-query-form"

export function SpaceSearchWorkspace() {
  const t = useTranslations("spaceSearch")
  const [provider, setProvider] = React.useState<SpaceSearchProvider>("fofa")
  return <Tabs value={provider} onValueChange={value => { if (value === "fofa" || value === "hunter" || value === "shodan") setProvider(value) }}>
    <TabsList variant="filter" aria-label={t("provider")}>
      {(["fofa", "hunter", "shodan"] as const).map(source => <TabsTrigger key={source} value={source}>{t(`providers.${source}`)}</TabsTrigger>)}
    </TabsList>
    <TabsContent key={provider} value={provider}><ProviderSearchWorkspace provider={provider} /></TabsContent>
  </Tabs>
}

function ProviderSearchWorkspace({ provider }: { provider: SpaceSearchProvider }) {
  const t = useTranslations("spaceSearch")
  const providerName = t(`providers.${provider}`)
  const locale = useLocale()
  const { userId, settings, search } = useSpaceSearch(provider)
  const [query, setQuery] = React.useState("")
  const [pageSize, setPageSize] = React.useState(provider === "shodan" ? "100" : "50")
  const [full, setFull] = React.useState(false)
  const [current, setCurrent] = React.useState<SpaceSearchPage | null>(null)
  const [submitted, setSubmitted] = React.useState<SpaceSearchInput | null>(null)
  const pages = React.useRef(new Map<number, SpaceSearchPage>())
  const generation = React.useRef(0)
  const [selection, setSelection] = React.useState(new Map<number, Set<number>>())
  const [allSelected, setAllSelected] = React.useState(false)
  const [error, setError] = React.useState("")
  const [importOpen, setImportOpen] = React.useState(false)
  const [importPlan, setImportPlan] = React.useState<SpaceSearchImportPlan | null>(null)
  const [imported, setImported] = React.useState<SpaceSearchImportProgress | null>(null)
  const clearSelection = () => { setSelection(new Map()); setAllSelected(false) }
  React.useEffect(() => {
    generation.current += 1
    pages.current.clear(); setQuery(""); setCurrent(null); setSubmitted(null); setSelection(new Map()); setAllSelected(false); setImported(null); setImportPlan(null); setImportOpen(false); setError("")
    return () => { generation.current += 1 }
  }, [userId])
  const reset = () => { generation.current += 1; pages.current.clear(); setCurrent(null); setSubmitted(null); clearSelection(); setImported(null); setImportPlan(null); setImportOpen(false); setError(""); search.reset() }
  const execute = async (input: SpaceSearchInput) => {
    const requestGeneration = generation.current
    setError("")
    try {
      const result = await search.mutateAsync(input)
      if (requestGeneration !== generation.current) return
      pages.current.set(input.page, result); setCurrent(result)
    } catch (err) { if (requestGeneration === generation.current) setError(getErrorMessage(getErrorResponseData(err)) || t("error")) }
  }
  const begin = async () => {
    const input = { query: query.trim(), page: 1, pageSize: Number(pageSize), full }
    if (!input.query) return
    generation.current += 1; pages.current.clear(); setCurrent(null); setSubmitted(input); clearSelection(); setImported(null); setImportPlan(null); setImportOpen(false)
    await execute(input)
  }
  const navigate = async (page: number) => {
    if (!submitted || search.isPending) return
    setError("")
    const cached = pages.current.get(page)
    if (cached) { setCurrent(cached); return }
    await execute({ ...submitted, page })
  }
  const selected = current ? selection.get(current.page) ?? new Set(allSelected ? current.results.filter(row => row.importable).map(row => row.rowId) : []) : new Set<number>()
  const selectPage = (rows: Set<number>) => { if (current) setSelection(value => new Map(value).set(current.page, rows)) }
  const selectedCount = allSelected && current
    ? Math.max(0, current.total - [...pages.current.values()].reduce((sum, page) => sum + page.results.filter(row => !row.importable || selection.has(page.page) && !selection.get(page.page)!.has(row.rowId)).length, 0))
    : [...selection.values()].reduce((sum, rows) => sum + rows.size, 0)
  const openImport = (all: boolean) => {
    if (!submitted || !current) return
    setImportPlan({ provider, query: submitted, all: all || allSelected, count: all ? current.total : selectedCount, pages: new Map(pages.current), selected: all ? new Map() : new Map([...selection].map(([page, rows]) => [page, [...rows].sort((a, b) => a - b)])) })
    setImported(null)
    setImportOpen(true)
  }
  if (settings.error) return <AppErrorState error={normalizeError(settings.error, { notFoundKind: "unexpected-error" })} onRetry={settings.refetch} />
  const status = settings.data
  const summary = imported?.summary
  return <ContentHandoff owner="fofa-search-workspace" layer="workspace" isLoading={settings.isPending}
    skeleton={<div className="flex min-h-120 flex-col gap-4" aria-label={t("loading")} aria-busy="true">
      <div className="flex min-h-9 items-center justify-between gap-2"><Badge variant="outline">{t("loading")}</Badge><Button variant="outline" disabled>{t("settings", { provider: providerName })}</Button></div>
      <p className="min-h-10 text-sm text-muted-foreground">{t("loading")}</p>
      <div {...getLoadingStructureSlotAttributes("fofa-query-panel")}><SpaceSearchQueryForm provider={provider} query={query} pageSize={pageSize} full={full} disabled onQuery={() => undefined} onPageSize={() => undefined} onFull={() => undefined} onSubmit={() => undefined} /></div>
      <p className="py-8 text-center text-sm text-muted-foreground">{t("initial", { provider: providerName })}</p>
    </div>}>
    {status && <div className="flex min-h-120 min-w-0 flex-col gap-4">
      <div className="flex min-h-9 flex-wrap items-center justify-between gap-2"><Badge variant={status.configured ? "success" : "outline"}>{status.configured ? t("configured", { provider: providerName }) : t("unconfigured", { provider: providerName })}</Badge>{status.canManage && <SpaceSearchSettingsDialog provider={provider} settings={status} onSaved={reset} />}</div>
      <p className="min-h-10 text-sm text-muted-foreground">{!status.canSearch ? t("permissionHint") : !status.configured ? status.canManage ? t(provider === "fofa" ? "setupHintWithEmail" : "setupHint", { provider: providerName }) : t("askAdmin", { provider: providerName }) : t("readyHint", { provider: providerName })}</p>
      <div {...getLoadingStructureSlotAttributes("fofa-query-panel")}><SpaceSearchQueryForm provider={provider} query={query} pageSize={pageSize} full={full} disabled={search.isPending} pending={search.isPending} ready={status.configured && status.canSearch} onQuery={value => { setQuery(value); clearSelection() }} onPageSize={value => { setPageSize(value); clearSelection() }} onFull={value => { setFull(value); clearSelection() }} onSubmit={() => void begin()} /></div>
      {error && <p role="alert" className="rounded-md border border-destructive p-3 text-sm text-destructive">{error}</p>}
      {search.isPending && !current && <Skeleton className="h-64 w-full" />}
      {!current && !search.isPending && <p className="py-8 text-center text-sm text-muted-foreground">{t("initial", { provider: providerName })}</p>}
      {current && <>
        <div className="flex flex-wrap items-center justify-between gap-2"><div className="min-w-0 text-sm"><p className="break-all font-medium">{current.query}</p><p className="text-muted-foreground">{t("resultSummary", { total: current.total, page: current.page, count: current.results.length })}</p></div>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={() => selectPage(new Set(current.results.filter(row => row.importable).map(row => row.rowId)))} disabled={search.isPending || !current.results.some(row => row.importable)}>{t("selectCurrentPage")}</Button>
            <Button variant="outline" size="sm" onClick={() => selectPage(new Set(current.results.filter(row => row.importable && !selected.has(row.rowId)).map(row => row.rowId)))} disabled={search.isPending}>{t("invertSelection")}</Button>
            <Button variant="outline" size="sm" onClick={() => { setAllSelected(true); setSelection(new Map()) }} disabled={search.isPending || !current.total}>{t("selectAllResults", { count: current.total })}</Button>
            <Button variant="outline" size="sm" onClick={clearSelection} disabled={!selectedCount || search.isPending}>{t("clearSelection")}</Button>
            <Button variant="outline" size="sm" disabled={!selectedCount || search.isPending} onClick={() => openImport(false)}>{t("syncSelected", { count: selectedCount })}</Button>
            <Button size="sm" disabled={!current.total || search.isPending} onClick={() => openImport(true)}>{t("syncAllResults", { count: current.total })}</Button>
          </div>
        </div>
        {selectedCount > 0 && <p className="text-sm text-muted-foreground">{t(allSelected ? "allResultsSelected" : "crossPageSelected", { count: selectedCount })}</p>}
        <SpaceSearchResultsTable rows={current.results} selected={selected} onSelect={selectPage} disabled={search.isPending} />
        <div className="flex flex-wrap items-center justify-between gap-2"><p className="text-xs text-muted-foreground">{t("expiresAt", { time: new Date(current.expiresAt).toLocaleString(locale) })}</p><div className="flex items-center gap-2"><Button variant="outline" size="sm" disabled={current.page <= 1 || search.isPending} onClick={() => void navigate(current.page - 1)}>{t("previous")}</Button><Button variant="outline" size="sm" disabled={!current.hasNext || search.isPending} onClick={() => void navigate(current.page + 1)}>{t("next")}</Button></div></div>
        {importPlan && <SpaceSearchImportDialog plan={importPlan} open={importOpen} onOpenChange={setImportOpen} onPage={page => { pages.current.set(page.page, page) }} onImported={result => { setImported(result); if (result.status === "completed") clearSelection() }} />}
      </>}
      {imported && summary && <div className="flex flex-col gap-2 rounded-md border bg-card p-3 text-sm" role="status">
        <p>{t(`syncStatus.${imported.status}`)}</p>
        <p>{t("syncProgress", { processed: summary.processedRows, total: summary.totalRows, pages: summary.completedPages })}</p>
        <p>{t("importSummary", { rows: summary.importedRows, assets: summary.assetCount, failed: summary.failedRows })}</p>
        {summary.skippedRows > 0 && <p>{t("skippedRows", { count: summary.skippedRows })}</p>}
        {summary.warnings.map(warning => <p key={warning} className="text-muted-foreground">{warning}</p>)}
        {summary.errors.map(item => <p key={`${item.page}-${item.rowId}`} className="text-destructive">{t("pageRowError", { page: item.page, number: item.rowId + 1, message: item.message })}</p>)}
        {imported.status !== "completed" && <Button variant="outline" size="sm" className="self-start" onClick={() => setImportOpen(true)}>{t("resumeSync")}</Button>}
        {summary.importedRows > 0 && <Button variant="link" size="sm" className="self-start" render={<Link href="/assets/" />}>{t("viewAssets")}</Button>}
      </div>}
    </div>}
  </ContentHandoff>
}
