"use client"

import { useState } from "react"
import Link from "next/link"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card"
import { Progress } from "@/components/ui/progress"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { StatMetricRow, type StatMetricRowItem } from "@/components/shared/metrics/stat-metric-row"
import { AppErrorState } from "@/components/shared/feedback/app-error-state"
import { useIntranetOverview } from "@/hooks/use-intranet"
import { normalizeError } from "@/lib/errors/normalize-error"
import { textRole } from "@/lib/typography"
import { IntranetOrganizationSelect } from "./intranet-selectors"

const severities = [
  { key: "critical", label: "严重", fill: "bg-severity-critical", text: "text-severity-critical" },
  { key: "high", label: "高危", fill: "bg-severity-high", text: "text-severity-high" },
  { key: "medium", label: "中危", fill: "bg-severity-medium", text: "text-severity-medium" },
  { key: "low", label: "低危", fill: "bg-severity-low", text: "text-severity-low" },
  { key: "info", label: "信息", fill: "bg-severity-info", text: "text-severity-info" },
  { key: "unknown", label: "未定级", fill: "bg-muted-foreground", text: "text-muted-foreground" },
] as const
const format = (value: number) => value.toLocaleString()
const percent = (value: number, total: number) => total ? Math.round(value / total * 1000) / 10 : 0

export function IntranetOverview({ projectId = "" }: { projectId?: string }) {
  const [org, setOrg] = useState(0)
  const query = useIntranetOverview(org, projectId)
  const data = query.data
  const items: StatMetricRowItem[] = data ? [
    ...(projectId ? [] : [{ key: "projects", title: "项目", value: data.projectCount }]),
    { key: "hosts", title: "主机", value: data.hostCount },
    { key: "services", title: "服务", value: data.serviceCount },
    { key: "findings", title: "安全发现", value: data.findingCount, footer: `${format(data.typeCount)} 种漏洞类型` },
  ].map(item => ({ ...item, tone: { label: "text-foreground", dot: "bg-primary" } })) : []

  return (
    <div className="@container/main min-w-0 space-y-3">
      {!projectId && <div className="flex flex-wrap items-center justify-between gap-2">
        <IntranetOrganizationSelect all value={org} onChange={setOrg} />
        <div className="flex gap-2">
          <Button size="sm" variant="outline" disabled={query.isFetching} onClick={() => void query.refetch()}>刷新</Button>
          <Button size="sm" render={<Link href="/internal-pentest/projects/" />}>内网项目</Button>
        </div>
      </div>}
      {query.error ? <AppErrorState error={normalizeError(query.error)} onRetry={query.refetch} /> : !data ? (
        <div role="status" aria-label="正在加载内网概况" className="space-y-3">
          <Skeleton className="h-24 w-full" />
          <div className="grid gap-3 lg:grid-cols-2"><Skeleton className="h-80 w-full" /><Skeleton className="h-80 w-full" /></div>
        </div>
      ) : <>
        <StatMetricRow items={items} featuredKey="findings" />
        <div className="grid min-w-0 gap-3 lg:grid-cols-2">
          <Card variant="compact" role="region" aria-label="漏洞危害程度分布" className="min-w-0">
            <CardHeader>
              <h2 className={textRole.sectionTitle}>漏洞危害程度</h2>
              <CardDescription>各危害等级的数量与占比</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {severities.map(({ key, label, fill, text }) => (
                <div key={key} className="space-y-2">
                  <div className={`flex items-center justify-between gap-3 ${textRole.body}`}>
                    <span className={text}>{label}</span>
                    <span className="tabular-nums">{format(data[key])} <span className="text-muted-foreground">/ {percent(data[key], data.findingCount)}%</span></span>
                  </div>
                  <Progress aria-label={`${label}漏洞占比`} value={percent(data[key], data.findingCount)} className="bg-muted" indicatorClassName={fill} />
                </div>
              ))}
            </CardContent>
          </Card>
          <Card variant="compact" role="region" aria-label="漏洞类型分布" className="min-w-0">
            <CardHeader>
              <h2 className={textRole.sectionTitle}>漏洞类型分布</h2>
              <CardDescription>共 {format(data.typeCount)} 类 · 按数量从高到低排列</CardDescription>
            </CardHeader>
            <CardContent>
              {!data.types.length ? <p className={textRole.bodySubtle}>尚无已登记漏洞，完成服务评估或 AI 分析后将在此展示类型分布。</p> : (
                <div className="max-h-80 overflow-y-auto">
                  <Table>
                    <TableHeader><TableRow><TableHead>类型</TableHead><TableHead className="text-right">数量</TableHead><TableHead className="w-2/5">占比</TableHead></TableRow></TableHeader>
                    <TableBody>{data.types.map(item => (
                      <TableRow key={item.vulnclass}>
                        <TableCell className="max-w-60 whitespace-normal break-words">{item.vulnclass}</TableCell>
                        <TableCell className="text-right tabular-nums">{format(item.count)}</TableCell>
                        <TableCell><div className="space-y-1"><span className={textRole.helperText}>{percent(item.count, data.findingCount)}%</span><Progress aria-label={`${item.vulnclass}占比`} value={percent(item.count, data.findingCount)} className="bg-muted" /></div></TableCell>
                      </TableRow>
                    ))}</TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
        <Card variant="compact" role="region" aria-label="扫描任务统计">
          <CardHeader><h2 className={textRole.sectionTitle}>扫描任务</h2></CardHeader>
          <CardContent>
            <dl className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              {[["进行中", data.runningScans], ["已完成", data.completedScans], ["失败／部分完成", data.failedScans]].map(([title, value]) => (
                <div key={title}>
                  <dt className={textRole.helperText}>{title}</dt>
                  <dd className={`mt-2 ${textRole.metricValueDisplay}`}>{value}</dd>
                </div>
              ))}
            </dl>
          </CardContent>
        </Card>
        <p className={textRole.helperText}>按当前组织或项目内已登记的安全发现统计；同一项目内的重复发现按指纹去重。</p>
      </>}
    </div>
  )
}
