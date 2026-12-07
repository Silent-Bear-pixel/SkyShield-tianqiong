"use client"

import { useState } from "react"
import Link from "next/link"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { AppErrorState } from "@/components/shared/feedback/app-error-state"
import { StatMetricRow, type StatMetricRowItem } from "@/components/shared/metrics/stat-metric-row"
import { TablePagination } from "@/components/ai/artex/table-pagination"
import { useFirmwareOverview } from "@/hooks/use-firmware"
import { normalizeError } from "@/lib/errors/normalize-error"
import { textRole } from "@/lib/typography"
import type { FirmwareSeverityCounts } from "@/types/firmware.types"

const severities = [
  { key: "critical", label: "严重", text: "text-severity-critical", fill: "bg-severity-critical" },
  { key: "high", label: "高危", text: "text-severity-high", fill: "bg-severity-high" },
  { key: "medium", label: "中危", text: "text-severity-medium", fill: "bg-severity-medium" },
  { key: "low", label: "低危", text: "text-severity-low", fill: "bg-severity-low" },
  { key: "info", label: "信息", text: "text-severity-info", fill: "bg-severity-info" },
  { key: "unknown", label: "未定级", text: "text-muted-foreground", fill: "bg-muted-foreground" },
] as const
const panel = "flex min-w-0 flex-col gap-4 rounded-lg border p-4"
const format = (n: number) => n.toLocaleString()
const percent = (value: number, total: number) => total ? Math.round(value / total * 1000) / 10 : 0

export function FirmwareOverview({ projectId = "" }: { projectId?: string }) {
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const query = useFirmwareOverview(page, pageSize, projectId)
  const data = query.data
  if (query.error) return <AppErrorState error={normalizeError(query.error)} onRetry={query.refetch} resourceLabel="项目概况" />
  if (!data) return <div role="status" aria-label="正在加载项目概况" className="space-y-4"><Skeleton className="h-28 w-full" /><Skeleton className="h-64 w-full" /></div>

  const items: StatMetricRowItem[] = [
    { key: "projects", title: "项目总数", value: data.projectCount, footer: `${format(data.projectsWithFindings)} 个项目存在风险`, tone: { label: "text-foreground", dot: "bg-primary" } },
    { key: "findings", title: "风险总数", value: data.findingCount, footer: `${format(data.typeCount)} 种风险类型`, tone: { label: "text-foreground", dot: "bg-primary" } },
    ...severities.slice(0, 4).map(({ key, label, text, fill }) => ({ key, title: label, value: data[key], footer: `占全部风险 ${percent(data[key], data.findingCount)}%`, tone: { label: text, dot: fill, value: text } })),
  ]
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className={textRole.sectionTitle}>{projectId ? `${data.projects[0]?.displayName ?? "项目"} · 统计` : "全部固件项目"}</h2>
          <p className={textRole.helperText}>{format(data.imageCount)} 个固件镜像 · {format(data.runCount)} 个分析任务 · {query.isFetching ? "正在更新…" : `更新于 ${new Date(data.updatedAt).toLocaleTimeString()}`}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {projectId && <Button size="sm" variant="outline" render={<Link href="/firmware-audit/overview/" />}>全部项目概况</Button>}
          <Button size="sm" variant="outline" disabled={query.isFetching} onClick={() => void query.refetch()}>刷新统计</Button>
          <Button size="sm" render={<Link href="/firmware-audit/projects/" />}>管理固件项目</Button>
          <Button size="sm" variant="outline" render={<Link href={`/firmware-audit/vulnerabilities/${projectId ? `?projectId=${projectId}` : ""}`} />}>管理固件漏洞</Button>
        </div>
      </div>
      <StatMetricRow items={items} featuredKey="findings" />
      {!data.projectCount ? (
        <section className={`${panel} items-center py-10 text-center`}>
          <h3 className={textRole.sectionTitle}>暂无固件项目</h3>
          <p className={textRole.bodySubtle}>创建项目并上传固件后，可在 AI 工作台选择“固件安全分析”开始分析。</p>
          <Button render={<Link href="/firmware-audit/projects/" />}>创建固件项目</Button>
        </section>
      ) : (
        <>
          <div className="grid min-w-0 gap-4 lg:grid-cols-2">
            <section className={panel} aria-label="风险危害程度分布">
              <h3 className={textRole.sectionTitle}>风险危害程度</h3>
              {severities.map(({ key, label, text, fill }) => (
                <div key={key} className="space-y-2">
                  <div className="flex items-center justify-between gap-3 text-sm"><span className={text}>{label}</span><span className="tabular-nums">{format(data[key])} <span className="text-muted-foreground">/ {percent(data[key], data.findingCount)}%</span></span></div>
                  <ShareBar label={`${label}风险占比`} value={percent(data[key], data.findingCount)} fill={fill} />
                </div>
              ))}
            </section>
            <section className={panel} aria-label="风险类型分布">
              <div className="flex items-center justify-between gap-2"><h3 className={textRole.sectionTitle}>风险类型</h3><span className={textRole.helperText}>共 {format(data.typeCount)} 类</span></div>
              {!data.types.length ? <p className={textRole.bodySubtle}>尚无已登记风险，完成分析后将在此展示类型分布。</p> : (
                <div className="max-h-80 overflow-y-auto">
                  <Table>
                    <TableHeader><TableRow><TableHead>类型</TableHead><TableHead className="text-right">数量</TableHead><TableHead className="w-2/5">占比</TableHead></TableRow></TableHeader>
                    <TableBody>{data.types.map(item => <TableRow key={item.category}><TableCell className="max-w-60 whitespace-normal break-words">{item.category}</TableCell><TableCell className="text-right tabular-nums">{format(item.count)}</TableCell><TableCell><div className="space-y-1"><span className={textRole.helperText}>{percent(item.count, data.findingCount)}%</span><ShareBar label={`${item.category}占比`} value={percent(item.count, data.findingCount)} /></div></TableCell></TableRow>)}</TableBody>
                  </Table>
                </div>
              )}
            </section>
          </div>
          <section className="min-w-0 overflow-hidden rounded-lg border" aria-label="项目风险统计">
            <div className="flex flex-wrap items-center justify-between gap-2 p-4"><h3 className={textRole.sectionTitle}>项目风险统计</h3><p className={textRole.helperText}>优先展示严重、高危风险较多的项目</p></div>
            <Table>
              <TableHeader><TableRow><TableHead>项目 / 所属组织</TableHead><TableHead className="text-right">风险数</TableHead>{severities.slice(0, 4).map(item => <TableHead key={item.key} className="text-right">{item.label}</TableHead>)}<TableHead className="text-right">信息 / 未定级</TableHead><TableHead className="text-right">类型数</TableHead><TableHead className="text-right">固件镜像</TableHead><TableHead className="text-right">分析任务</TableHead><TableHead>最近任务</TableHead><TableHead>操作</TableHead></TableRow></TableHeader>
              <TableBody>{data.projects.map(item => <TableRow key={item.id}>
                <TableCell className="max-w-64 whitespace-normal break-words"><Link href={`/firmware-audit/projects/${item.id}/`} className="font-medium hover:underline">{item.displayName}</Link><div className={textRole.helperText}>{item.organizationName}</div></TableCell>
                <TableCell className="text-right font-medium tabular-nums">{format(item.findingCount)}</TableCell>
                {severities.slice(0, 4).map(severity => <SeverityCell key={severity.key} counts={item} severity={severity} />)}
                <TableCell className="text-right tabular-nums">{format(item.info)} / {format(item.unknown)}</TableCell><TableCell className="text-right tabular-nums">{format(item.typeCount)}</TableCell><TableCell className="text-right tabular-nums">{format(item.imageCount)}</TableCell><TableCell className="text-right tabular-nums">{format(item.runCount)}</TableCell><TableCell>{item.lastAuditAt ? new Date(item.lastAuditAt).toLocaleString() : "尚未分析"}</TableCell><TableCell><Link href={`/firmware-audit/overview/?projectId=${item.id}`} className="text-primary hover:underline">项目统计</Link></TableCell>
              </TableRow>)}</TableBody>
            </Table>
            <TablePagination page={page} pageSize={pageSize} total={data.projectCount} onPageChange={setPage} onPageSizeChange={size => { setPageSize(size); setPage(1) }} />
          </section>
        </>
      )}
      <p className={textRole.helperText}>分析记录及风险报告可在项目详情中查看和导出。</p>
    </div>
  )
}

function SeverityCell({ counts, severity }: { counts: FirmwareSeverityCounts; severity: typeof severities[number] }) {
  return <TableCell className={`text-right tabular-nums ${counts[severity.key] ? severity.text : "text-muted-foreground"}`}>{format(counts[severity.key])}</TableCell>
}

function ShareBar({ label, value, fill = "bg-primary" }: { label: string; value: number; fill?: string }) {
  return <div role="progressbar" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={100} className="h-2 overflow-hidden rounded-full bg-muted"><div className={`h-full rounded-full ${fill}`} style={{ width: `${value}%` }} /></div>
}
