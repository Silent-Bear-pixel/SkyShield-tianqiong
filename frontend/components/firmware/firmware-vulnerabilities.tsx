"use client"

import { useMemo, useState } from "react"
import type { ColumnDef } from "@tanstack/react-table"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
import { Tabs, TabsList, TabsTrigger, TabsCountBadge } from "@/components/ui/tabs"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog"
import { BusinessListDataTable } from "@/components/shared/data-table/business-list-data-table"
import { SimpleSearchToolbar } from "@/components/shared/data-table/simple-search-toolbar"
import { SelectedRowActionBar } from "@/components/shared/data-table/selected-row-action-bar"
import { VulnerabilityStatCards, VulnerabilityStatCardsLoadingState } from "@/components/vulnerabilities/vulnerability-stat-cards"
import { useFirmwareVulnerabilities, useFirmwareVulnerabilityActions } from "@/hooks/use-firmware-vulnerabilities"
import { getSeverityVariant } from "@/lib/severity-config"
import { getErrorMessage } from "@/lib/api-client"
import { FirmwareVulnerabilityDetailDrawer, firmwareSeverityLabels, firmwareConfidenceLabels } from "./firmware-vulnerability-detail"
import type { FirmwareVulnerability, FirmwareVulnerabilityFilter, FirmwareVulnerabilityOption, FirmwareVulnerabilityReview } from "@/types/firmware-vulnerability.types"

function Filter({ label, value = "", options, onChange }: { label: string; value?: string; options: FirmwareVulnerabilityOption[]; onChange: (value: string) => void }) {
  return <Select value={value || "all"} onValueChange={next => onChange(next === "all" ? "" : next ?? "")}><SelectTrigger size="sm" aria-label={label} className="w-40"><SelectValue>{value ? options.find(item => item.id === value)?.label ?? value : label}</SelectValue></SelectTrigger><SelectContent><SelectItem value="all">全部{label}</SelectItem>{options.map(item => <SelectItem key={item.id} value={item.id}>{item.label}</SelectItem>)}</SelectContent></Select>
}
const optionsOf = (values: Record<string, string>) => Object.entries(values).map(([id, label]) => ({ id, label }))
const orderLabels = { severity: "按危害程度", newest: "最近发现优先", oldest: "首次发现优先", name: "按漏洞名称" }

export function FirmwareVulnerabilities({ projectId = "" }: { projectId?: string }) {
  const [filter, setFilter] = useState<FirmwareVulnerabilityFilter>({ page: 1, pageSize: 20, projectId, review: "all", order: "severity" })
  const [search, setSearch] = useState(""), [selected, setSelected] = useState<FirmwareVulnerability[]>([]), [active, setActive] = useState<FirmwareVulnerability | null>(null), [deleting, setDeleting] = useState<string[]>([])
  const query = useFirmwareVulnerabilities(filter), actions = useFirmwareVulnerabilityActions(), data = query.data
  const [error, setError] = useState("")
  const busy = actions.review.isPending || actions.remove.isPending
  const change = (patch: Partial<FirmwareVulnerabilityFilter>) => { setFilter(current => ({ ...current, ...patch, page: patch.page ?? 1 })); setSelected([]); setError("") }
  const review = async (ids: string[], reviewed: boolean) => {
    setError("")
    try { await actions.review.mutateAsync({ ids, reviewed }); setSelected([]); if (filter.review !== "all" && data && ids.length >= data.vulnerabilities.length && filter.page > 1) change({ page: filter.page - 1 }) } catch (reason) { setError(getErrorMessage(reason)) }
  }
  const columns = useMemo<ColumnDef<FirmwareVulnerability>[]>(() => [
    { id: "select", size: 36, enableHiding: false, header: ({ table }) => <Checkbox aria-label="选择当前页" checked={table.getIsAllPageRowsSelected()} indeterminate={table.getIsSomePageRowsSelected() && !table.getIsAllPageRowsSelected()} onCheckedChange={value => table.toggleAllPageRowsSelected(Boolean(value))} />, cell: ({ row }) => <Checkbox aria-label={`选择 ${row.original.displayName}`} checked={row.getIsSelected()} onCheckedChange={value => row.toggleSelected(Boolean(value))} /> },
    { accessorKey: "reviewed", header: "审查状态", size: 90, cell: ({ row }) => <Badge size="compact" variant={row.original.reviewed ? "success" : "outline"}>{row.original.reviewed ? "已审查" : "待审查"}</Badge> },
    { accessorKey: "severity", header: "危害程度", size: 80, cell: ({ row }) => <Badge size="compact" variant={getSeverityVariant(row.original.severity)}>{firmwareSeverityLabels[row.original.severity]}</Badge> },
    { accessorKey: "displayName", header: "漏洞名称", size: 300, cell: ({ row }) => <span className="block truncate font-medium" title={row.original.displayName}>{row.original.displayName}</span> },
    { accessorKey: "categoryLabel", header: "漏洞类型", size: 155, cell: ({ row }) => <span className="block truncate" title={`${row.original.categoryLabel} · ${row.original.category}`}>{row.original.categoryLabel}</span> },
    { accessorKey: "projectName", header: "项目 / 组织", size: 185, cell: ({ row }) => <div className="min-w-0"><p className="truncate" title={row.original.projectName}>{row.original.projectName}</p><p className="truncate text-xs text-muted-foreground" title={row.original.organizationName}>{row.original.organizationName}</p></div> },
    { accessorKey: "imageName", header: "固件名称", size: 160, cell: ({ row }) => <span className="block truncate" title={`${row.original.imageName} · ${row.original.sha256}`}>{row.original.imageName}</span> },
    { accessorKey: "confidence", header: "可信度", size: 70, cell: ({ row }) => firmwareConfidenceLabels[row.original.confidence] ?? "未说明" },
    { accessorKey: "lastSeenAt", header: "最近发现", size: 160, cell: ({ row }) => new Date(row.original.lastSeenAt).toLocaleString() },
  ], [])
  const opts = data?.options
  const toolbar = <div className="flex flex-wrap items-center gap-2">
    <SimpleSearchToolbar value={search} onChange={setSearch} onSubmit={() => change({ query: search.trim() })} placeholder="搜索漏洞名称、位置、固件或 SHA256" showButton />
    <Filter label="所属组织" value={filter.organizationId?.toString()} options={opts?.organizations ?? []} onChange={value => change({ organizationId: value ? Number(value) : undefined, projectId: "", imageId: "" })} />
    <Filter label="固件项目" value={filter.projectId} options={opts?.projects ?? []} onChange={value => change({ projectId: value, imageId: "" })} />
    <Filter label="固件镜像" value={filter.imageId} options={opts?.images ?? []} onChange={value => change({ imageId: value })} />
    <Filter label="危害程度" value={filter.severity} options={optionsOf(firmwareSeverityLabels)} onChange={value => change({ severity: value })} />
    <Filter label="漏洞类型" value={filter.category} options={opts?.categories ?? []} onChange={value => change({ category: value })} />
    <Filter label="可信度" value={filter.confidence} options={optionsOf(firmwareConfidenceLabels)} onChange={value => change({ confidence: value })} />
  </div>
  return <div className="flex min-w-0 flex-col gap-4">
    {data ? <VulnerabilityStatCards counts={data.summary} pendingCount={data.summary.pending} reviewedCount={data.summary.reviewed} /> : <VulnerabilityStatCardsLoadingState />}
    <div className="flex flex-wrap items-center justify-between gap-2"><Tabs value={filter.review} onValueChange={value => change({ review: value as FirmwareVulnerabilityReview })}><TabsList variant="content" size="sm">{([['all', '全部漏洞', data?.summary.total], ['pending', '待审查', data?.summary.pending], ['reviewed', '已审查', data?.summary.reviewed]] as const).map(([value, label, count]) => <TabsTrigger key={value} value={value} variant="content" size="sm">{label}<TabsCountBadge>{count ?? 0}</TabsCountBadge></TabsTrigger>)}</TabsList></Tabs><div className="flex gap-2"><Select value={filter.order} onValueChange={order => change({ order: (order ?? "severity") as FirmwareVulnerabilityFilter["order"] })}><SelectTrigger size="sm" aria-label="排序" className="w-36"><SelectValue>{orderLabels[filter.order ?? "severity"]}</SelectValue></SelectTrigger><SelectContent><SelectItem value="severity">按危害程度</SelectItem><SelectItem value="newest">最近发现优先</SelectItem><SelectItem value="oldest">首次发现优先</SelectItem><SelectItem value="name">按漏洞名称</SelectItem></SelectContent></Select><Button size="sm" variant="outline" disabled={query.isFetching} onClick={() => void query.refetch()}>刷新</Button><Button size="sm" variant="outline" disabled={!data?.totalSize || actions.exportCSV.isPending} onClick={() => { setError(""); actions.exportCSV.mutate(filter, { onError: reason => setError(getErrorMessage(reason)) }) }}>{actions.exportCSV.isPending ? "正在导出…" : "导出筛选结果"}</Button></div></div>
    {(error || query.error) && <div role="alert" className="text-sm text-destructive">{error || getErrorMessage(query.error)}{query.error && <Button variant="link" onClick={() => void query.refetch()}>重试</Button>}</div>}
    <BusinessListDataTable data={data?.vulnerabilities ?? []} columns={columns} getRowId={row => row.id} state={{ pagination: { pageIndex: filter.page - 1, pageSize: filter.pageSize }, paginationInfo: { total: data?.totalSize ?? 0, totalPages: Math.ceil((data?.totalSize ?? 0) / filter.pageSize), page: filter.page, pageSize: filter.pageSize }, onPaginationChange: value => change({ page: value.pageIndex + 1, pageSize: value.pageSize }), onSelectionChange: setSelected, selectedRows: selected, sortingMode: "none" }} behavior={{ onRowClick: row => setActive(row as FirmwareVulnerability), getRowActionLabel: row => `查看漏洞 ${(row as FirmwareVulnerability).displayName}`, expandColumnIds: ["displayName"] }} actions={{ showAddButton: false }} ui={{ toolbarLeft: toolbar, showColumnVisibility: true, rowDensity: "dense", loading: query.isPending, loadingRowCount: 6, stableSurfaceRowCount: 6, pageSizeOptions: [20, 50, 100], emptyMessage: "暂无符合条件的固件漏洞", tableClassName: "min-w-[1200px]" }} />
    <SelectedRowActionBar selectedCount={selected.length} ariaLabel="固件漏洞批量操作" countLabel={`已选 ${selected.length} 项`} clearSelectionLabel="取消选择" onClearSelection={() => setSelected([])} actions={[{ key: "review", label: "标记为已审查", disabled: busy || selected.some(row => !row.canManage), onClick: () => void review(selected.map(row => row.id), true) }, { key: "pending", label: "标记为待审查", disabled: busy || selected.some(row => !row.canManage), onClick: () => void review(selected.map(row => row.id), false) }, { key: "delete", label: "删除", tone: "destructive", disabled: busy || selected.some(row => !row.canManage), onClick: () => setDeleting(selected.map(row => row.id)) }]} />
    <p className="text-xs text-muted-foreground">同一固件镜像的重复发现合并展示，不同镜像分别管理。人工审查不代表漏洞已修复。{data?.summary.unknown ? `另有 ${data.summary.unknown} 条未定级风险。` : ""}</p>
    {active && <FirmwareVulnerabilityDetailDrawer key={active.id} vulnerability={active} busy={busy} error={error} onClose={() => setActive(null)} onReview={reviewed => void review([active.id], reviewed)} onDelete={() => setDeleting([active.id])} />}
    <Dialog open={deleting.length > 0} onOpenChange={open => { if (!open && !actions.remove.isPending) setDeleting([]) }}><DialogContent><DialogHeader><DialogTitle>删除 {deleting.length} 条固件漏洞？</DialogTitle><DialogDescription>仅从固件漏洞管理中移除，原始分析证据、任务和报告保留。同一镜像的后续重复发现不会恢复已删除的条目。</DialogDescription></DialogHeader>{actions.remove.error && <p role="alert" className="text-sm text-destructive">{getErrorMessage(actions.remove.error)}</p>}<div className="flex justify-end gap-2"><Button variant="outline" disabled={actions.remove.isPending} onClick={() => setDeleting([])}>取消</Button><Button variant="destructive" disabled={actions.remove.isPending} onClick={async () => { try { await actions.remove.mutateAsync(deleting); if (active && deleting.includes(active.id)) setActive(null); setDeleting([]); setSelected([]); if (data && deleting.length >= data.vulnerabilities.length && filter.page > 1) change({ page: filter.page - 1 }) } catch { /* The dialog shows the mutation error. */ } }}>{actions.remove.isPending ? "正在删除…" : "确认删除"}</Button></div></DialogContent></Dialog>
  </div>
}
