"use client"

import { useState } from "react"
import { useFirmwareReport } from "@/hooks/use-firmware"
import { Markdown } from "@/components/settings/ai/artex-markdown"
import { getErrorMessage } from "@/lib/api-client"
import { Button } from "@/components/ui/button"

export function FirmwareReportPreview({ project, run }: { project: string; run: string }) {
  const [open, setOpen] = useState(false)
  const report = useFirmwareReport(project, run, open)
  return <details className="rounded-md border p-4" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary className="cursor-pointer font-medium">报告预览</summary>
    {open && <div className="mt-4 min-w-0">
      {report.isPending ? <p className="text-sm text-muted-foreground">正在读取报告…</p> : report.error ? <p role="alert">{getErrorMessage(report.error)}<Button variant="link" onClick={() => void report.refetch()}>重试</Button></p> : report.data && <Markdown text={report.data.markdown} />}
    </div>}
  </details>
}
