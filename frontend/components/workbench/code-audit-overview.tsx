"use client"

import { useState } from "react"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { AppErrorState } from "@/components/shared/feedback/app-error-state"
import { StatMetricRow, type StatMetricRowItem } from "@/components/shared/metrics/stat-metric-row"
import { TablePagination } from "@/components/ai/artex/table-pagination"
import { useCodeAuditOverview } from "@/hooks/use-workbench"
import { normalizeError } from "@/lib/errors/normalize-error"
import { textRole } from "@/lib/typography"
import type { AuditSeverityCounts } from "@/types/workbench.types"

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

export function CodeAuditOverviewPage() {
  const projectId = useSearchParams().get("projectId") ?? ""
  return <CodeAuditOverview key={projectId} projectId={projectId} />
}

export function CodeAuditOverview({ projectId = "" }: { projectId?: string }) {
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const query = useCodeAuditOverview(page, pageSize, projectId)
  const data = query.data
  if (query.error) return <AppErrorState error={normalizeError(query.error)} onRetry={query.refetch} resourceLabel="项目概况" />
  if (!data) return <div role="status" aria-label="正在加载项目概况" className="space-y-4"><Skeleton className="h-28 w-full" /><Skeleton className="h-64 w-full" /></div>

  const items: StatMetricRowItem[] = [
    { key: "projects", title: "项目总数", value: data.projectCount, footer: `${format(data.projectsWithFindings)} 个项目存在漏洞`, tone: { label: "text-foreground", dot: "bg-primary" } },
    { key: "findings", title: "漏洞总数", value: data.findingCount, footer: `${format(data.typeCount)} 种漏洞类型`, tone: { label: "text-foreground", dot: "bg-primary" } },
    ...severities.slice(0, 4).map(({ key, label, text, fill }) => ({ key, title: label, value: data[key], footer: `占全部漏洞 ${percent(data[key], data.findingCount)}%`, tone: { label: text, dot: fill, value: text } })),
  ]
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className={textRole.sectionTitle}>{projectId ? `${data.projects[0]?.displayName ?? "项目"} · 统计` : "全部源码项目"}</h2>
          <p className={textRole.helperText}>累计 {format(data.runCount)} 个审计任务 · {query.isFetching ? "正在更新…" : `更新于 ${new Date(data.updatedAt).toLocaleTimeString()}`}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {projectId && <Button size="sm" variant="outline" render={<Link href="/code-audit/overview/" />}>全部项目概况</Button>}
          <Button size="sm" variant="outline" disabled={query.isFetching} onClick={() => void query.refetch()}>刷新统计</Button>
          <Button size="sm" render={<Link href="/code-audit/projects/" />}>管理源码项目</Button>
        </div>
      </div>
      <StatMetricRow items={items} featuredKey="findings" />
      {!data.projectCount ? (
        <section className={`${panel} items-center py-10 text-center`}>
          <h3 className={textRole.sectionTitle}>暂无源码项目</h3>
          <p className={textRole.bodySubtle}>创建项目并上传源码后，可在 AI 工作台选择“代码审计”开始审计。</p>
          <Button render={<Link href="/code-audit/projects/" />}>创建源码项目</Button>
        </section>
      ) : (
        <>
          <div className="grid min-w-0 gap-4 lg:grid-cols-2">
            <section className={panel} aria-label="漏洞危害程度分布">
              <h3 className={textRole.sectionTitle}>漏洞危害程度</h3>
              {severities.map(({ key, label, text, fill }) => (
                <div key={key} className="space-y-2">
                  <div className="flex items-center justify-between gap-3 text-sm"><span className={text}>{label}</span><span className="tabular-nums">{format(data[key])} <span className="text-muted-foreground">/ {percent(data[key], data.findingCount)}%</span></span></div>
                  <ShareBar label={`${label}漏洞占比`} value={percent(data[key], data.findingCount)} fill={fill} />
                </div>
              ))}
            </section>
            <section className={panel} aria-label="漏洞类型分布">
              <div className="flex items-center justify-between gap-2"><h3 className={textRole.sectionTitle}>漏洞类型</h3><span className={textRole.helperText}>共 {format(data.typeCount)} 类</span></div>
              {!data.types.length ? <p className={textRole.bodySubtle}>尚无已登记漏洞，完成审计后将在此展示类型分布。</p> : (
                <div className="max-h-80 overflow-y-auto">
                  <Table>
                    <TableHeader><TableRow><TableHead>类型</TableHead><TableHead className="text-right">数量</TableHead><TableHead className="w-2/5">占比</TableHead></TableRow></TableHeader>
                    <TableBody>{data.types.map(item => <TableRow key={item.vulnclass}><TableCell className="max-w-60 whitespace-normal break-words">{item.vulnclass}</TableCell><TableCell className="text-right tabular-nums">{format(item.count)}</TableCell><TableCell><div className="space-y-1"><span className={textRole.helperText}>{percent(item.count, data.findingCount)}%</span><ShareBar label={`${item.vulnclass}占比`} value={percent(item.count, data.findingCount)} /></div></TableCell></TableRow>)}</TableBody>
                  </Table>
                </div>
              )}
            </section>
          </div>
          <section className="min-w-0 overflow-hidden rounded-lg border" aria-label="项目漏洞统计">
            <div className="flex flex-wrap items-center justify-between gap-2 p-4"><h3 className={textRole.sectionTitle}>项目漏洞统计</h3><p className={textRole.helperText}>优先展示严重、高危漏洞较多的项目</p></div>
            <Table>
              <TableHeader><TableRow><TableHead>项目 / 所属组织</TableHead><TableHead className="text-right">漏洞数</TableHead>{severities.slice(0, 4).map(item => <TableHead key={item.key} className="text-right">{item.label}</TableHead>)}<TableHead className="text-right">信息 / 未定级</TableHead><TableHead className="text-right">类型数</TableHead><TableHead className="text-right">审计任务</TableHead><TableHead>最近任务</TableHead><TableHead>操作</TableHead></TableRow></TableHeader>
              <TableBody>{data.projects.map(item => <TableRow key={item.id}>
                <TableCell className="max-w-64 whitespace-normal break-words"><Link href={`/code-audit/projects/${item.id}/`} className="font-medium hover:underline">{item.displayName}</Link><div className={textRole.helperText}>{item.organizationName}</div></TableCell>
                <TableCell className="text-right font-medium tabular-nums">{format(item.findingCount)}</TableCell>
                {severities.slice(0, 4).map(severity => <SeverityCell key={severity.key} counts={item} severity={severity} />)}
                <TableCell className="text-right tabular-nums">{format(item.info)} / {format(item.unknown)}</TableCell><TableCell className="text-right tabular-nums">{format(item.typeCount)}</TableCell><TableCell className="text-right tabular-nums">{format(item.runCount)}</TableCell><TableCell>{item.lastAuditAt ? new Date(item.lastAuditAt).toLocaleString() : "尚未审计"}</TableCell><TableCell><Link href={`/code-audit/overview/?projectId=${item.id}`} className="text-primary hover:underline">项目统计</Link></TableCell>
              </TableRow>)}</TableBody>
            </Table>
            <TablePagination page={page} pageSize={pageSize} total={data.projectCount} onPageChange={setPage} onPageSizeChange={size => { setPageSize(size); setPage(1) }} />
          </section>
        </>
      )}
      <p className={textRole.helperText}>代码审计漏洞与报告保留在项目内，不同步至“组织与风险 → 漏洞”。</p>
    </div>
  )
}

function SeverityCell({ counts, severity }: { counts: AuditSeverityCounts; severity: typeof severities[number] }) {
  return <TableCell className={`text-right tabular-nums ${counts[severity.key] ? severity.text : "text-muted-foreground"}`}>{format(counts[severity.key])}</TableCell>
}

function ShareBar({ label, value, fill = "bg-primary" }: { label: string; value: number; fill?: string }) {
  return <div role="progressbar" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={100} className="h-2 overflow-hidden rounded-full bg-muted"><div className={`h-full rounded-full ${fill}`} style={{ width: `${value}%` }} /></div>
}
