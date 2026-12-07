"use client"

import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { useAuth } from "@/hooks/use-auth"
import { WorkbenchService } from "@/services/workbench.service"
import { Markdown } from "@/components/settings/ai/artex-markdown"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"

function ReportContent({ project, run }: { project: string; run: string }) {
  const user = useAuth().data?.user?.id
  const report = useQuery({ queryKey: ["code-audit-report", user, project, run], queryFn: () => WorkbenchService.report(project, run), enabled: Boolean(user), staleTime: 0 })
  if (report.isPending) return <Skeleton className="h-48 w-full" />
  if (report.error) return <p role="alert">报告加载失败：{report.error.message}<Button variant="link" onClick={() => void report.refetch()}>重试</Button></p>
  return report.data ? <>
    <Button size="sm" className="self-start" onClick={() => { const url = URL.createObjectURL(new Blob([report.data.markdown], { type: "text/markdown;charset=utf-8" })); const link = document.createElement("a"); link.href = url; link.download = report.data.filename; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000) }}>下载 Markdown 报告</Button>
    <Markdown text={report.data.markdown} />
  </> : null
}

export function CodeAuditReport({ project, run }: { project: string; run: string }) {
  const [open, setOpen] = useState(false)
  return <><Button size="sm" variant="outline" onClick={() => setOpen(true)}>审计报告</Button><Dialog open={open} onOpenChange={setOpen}><DialogContent className="max-h-[90vh] overflow-auto sm:max-w-5xl"><DialogHeader><DialogTitle>代码审计报告</DialogTitle><DialogDescription>按 CodeAudit skills 模板汇总已登记发现；执行中的报告为当前快照，零发现不代表安全。</DialogDescription></DialogHeader>
    {open && <ReportContent project={project} run={run} />}
  </DialogContent></Dialog></>
}
