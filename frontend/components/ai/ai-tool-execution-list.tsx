"use client"

import * as React from "react"
import { BulkRecordDelete } from "./bulk-record-delete"
import Link from "next/link"
import { useLocale, useTranslations } from "next-intl"
import { AppErrorState } from "@/components/shared/feedback/app-error-state"
import { ContentHandoff } from "@/components/shared/loading/content-handoff"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useAIToolExecution, useAIToolExecutions } from "@/hooks/use-ai-tool-executions"
import { normalizeError } from "@/lib/errors/normalize-error"
import { textRole } from "@/lib/typography"
import type { AIToolExecutionSource } from "@/types/ai-tool-execution.types"

export function AIToolExecutionList({ workbenchKind }: { workbenchKind?: string }) {
  const t = useTranslations("aiTools")
  const locale = useLocale()
  const [search, setSearch] = React.useState("")
  const [query, setQuery] = React.useState("")
  const [cursors, setCursors] = React.useState<string[]>([""])
  const [page, setPage] = React.useState(0)
  const [checked, setChecked] = React.useState<Set<string>>(new Set())
  const [selected, setSelected] = React.useState<string | null>(null)
  const [view, setView] = React.useState<"conversation" | "task" | "code_audit" | "internal_pentest" | "firmware_audit">(workbenchKind === "code_audit" ? "code_audit" : "conversation")
  const source: AIToolExecutionSource = view === "conversation" ? "conversation" : "task"
  const scope = workbenchKind ?? (view === "code_audit" || view === "internal_pentest" || view === "firmware_audit" ? view : undefined)
  React.useEffect(() => {
    const requested = new URLSearchParams(window.location.search).get("source"); if (requested === "conversation" || requested === "task" || requested === "code_audit" || requested === "internal_pentest" || requested === "firmware_audit") setView(requested)
  }, [])
  const list = useAIToolExecutions(source, query, cursors[page], scope)
  const detail = useAIToolExecution(source, selected, scope)
  const selectionKey = `${view}:${scope ?? ""}:`
  const rows = list.data?.executions ?? []
  const checkedIDs = rows.filter(item => checked.has(selectionKey + item.id)).map(item => item.id)
  const toggleChecked = (id: string, value: boolean) => setChecked(current => { const next = new Set(current); if (value) next.add(selectionKey + id); else next.delete(selectionKey + id); return next })
  React.useEffect(() => {
    const timer = window.setTimeout(() => { setQuery(search.trim()); setCursors([""]); setPage(0) }, 300)
    return () => window.clearTimeout(timer)
  }, [search])
  if (list.error) return <AppErrorState error={normalizeError(list.error, { notFoundKind: "unexpected-error" })} onRetry={list.refetch} />

  return <div className="flex min-w-0 flex-col gap-3">
    {!workbenchKind && <Tabs value={view} onValueChange={value => { if (value === "conversation" || value === "task" || value === "code_audit" || value === "internal_pentest" || value === "firmware_audit") { setView(value); const url = new URL(window.location.href); url.searchParams.set("source", value); window.history.replaceState(null, "", url); setCursors([""]); setPage(0); setSelected(null) } }}>
      <TabsList variant="filter"><TabsTrigger value="conversation">{t("chatSource")}</TabsTrigger><TabsTrigger value="task">{t("taskSource")}</TabsTrigger><TabsTrigger value="code_audit">代码审计</TabsTrigger><TabsTrigger value="internal_pentest">内网渗透</TabsTrigger><TabsTrigger value="firmware_audit">固件安全</TabsTrigger></TabsList>
    </Tabs>}
    <div className="flex flex-wrap items-center gap-2"><Input value={search} onChange={event => setSearch(event.target.value)} placeholder={t("search")} aria-label={t("search")} className="max-w-sm" /><BulkRecordDelete kind={source === "task" ? "task_tool" : "tool"} ids={checkedIDs} onDeleted={async ids => {
      setChecked(current => new Set([...current].filter(key => !ids.some(id => key === selectionKey + id))))
      if (selected && ids.includes(selected)) setSelected(null)
      await list.refetch()
    }} /></div>
    <ContentHandoff owner="ai-tool-execution-content" layer="workspace" isLoading={list.isPending}
      skeleton={<div className="flex flex-col gap-2" aria-label={t("loading")}>{[0, 1, 2, 3].map(row => <Skeleton key={row} className="h-10 w-full" />)}</div>}>
      <Table><TableHeader><TableRow><TableHead className="w-10"><input type="checkbox" aria-label="全选本页工具执行记录" checked={rows.length > 0 && checkedIDs.length === rows.length} onChange={event => setChecked(event.target.checked ? new Set(rows.map(item => selectionKey + item.id)) : new Set())} /></TableHead><TableHead>{t("tool")}</TableHead><TableHead>{source === "task" ? t("taskSource") : t(workbenchKind ? "task" : "conversation")}</TableHead><TableHead>{t("status")}</TableHead><TableHead>{t("time")}</TableHead><TableHead /></TableRow></TableHeader>
        <TableBody>
          {list.data?.executions.map(item => <TableRow key={item.id}><TableCell><input type="checkbox" aria-label={`选择工具执行记录 #${item.id}`} checked={checked.has(selectionKey + item.id)} onChange={event => toggleChecked(item.id, event.target.checked)} /></TableCell>
            <TableCell>{item.tool}</TableCell><TableCell>{(scope === "code_audit" || scope === "internal_pentest" || scope === "firmware_audit") && item.taskId ? <Link className="underline" href={`${scope === "firmware_audit" ? "/firmware-audit/tasks" : scope === "internal_pentest" ? "/internal-pentest/tasks" : "/code-audit/tasks"}/${item.taskId}/`}>{item.conversation}</Link> : item.conversation}</TableCell><TableCell>{t(item.status)}</TableCell>
            <TableCell>{new Date(item.createdAt).toLocaleString(locale)}</TableCell>
            <TableCell><Button variant="outline" size="sm" onClick={() => setSelected(item.id)}>{t("detail")}</Button></TableCell>
          </TableRow>)}
          {!list.data?.executions.length && <TableRow><TableCell colSpan={6}>{t("empty")}</TableCell></TableRow>}
        </TableBody>
      </Table>
    </ContentHandoff>
    <div className="flex items-center justify-end gap-2">
      <span className={textRole.helperText}>{t("page", { number: page + 1 })}</span>
      <Button variant="outline" size="sm" disabled={page === 0} onClick={() => setPage(value => value - 1)}>{t("previous")}</Button>
      <Button variant="outline" size="sm" disabled={!list.data?.nextBefore} onClick={() => {
        const next = list.data?.nextBefore
        if (next) { setCursors(existing => [...existing.slice(0, page + 1), next]); setPage(value => value + 1) }
      }}>{t("next")}</Button>
    </div>
    <Dialog open={Boolean(selected)} onOpenChange={value => { if (!value) setSelected(null) }}>
      <DialogContent><DialogHeader><DialogTitle>{detail.data?.tool || t("detail")}</DialogTitle><DialogDescription>{detail.data?.conversation}</DialogDescription></DialogHeader>
        {detail.error ? <AppErrorState error={normalizeError(detail.error, { notFoundKind: "unexpected-error" })} onRetry={detail.refetch} /> : detail.isPending ? <Skeleton className="h-32 w-full" /> : <div className="flex min-w-0 flex-col gap-3">
          <div><h3 className={textRole.sectionTitle}>{t("input")}</h3><pre className="overflow-auto whitespace-pre-wrap break-all">{detail.data?.input}</pre></div>
          <div><h3 className={textRole.sectionTitle}>{t("output")}</h3><pre className="overflow-auto whitespace-pre-wrap break-all">{detail.data?.output || "—"}</pre></div>
        </div>}
      </DialogContent>
    </Dialog>
  </div>
}
