"use client"

import { Button } from "@/components/ui/button"
import { useFirmwareReportExport } from "@/hooks/use-firmware-report-export"
import { getErrorMessage } from "@/lib/api-client"

export function FirmwareReportExport({ project, run, ready }: { project: string; run: string; ready: boolean }) {
  const { pending, error, download } = useFirmwareReportExport(project, run, ready)
  return <div className="space-y-1">
    <div className="flex flex-wrap gap-2">
      <Button size="sm" variant="outline" disabled={!!pending} onClick={() => void download("markdown")}>{pending === "markdown" ? "正在导出 Markdown…" : ready ? "下载 Markdown 报告" : "导出 Markdown 草稿"}</Button>
      <Button size="sm" variant="outline" disabled={!!pending} onClick={() => void download("pdf")}>{pending === "pdf" ? "正在生成 PDF…" : ready ? "下载 PDF 报告" : "导出 PDF 草稿"}</Button>
    </div>
    {!!error && <p role="alert" className="max-w-sm text-xs text-destructive">{getErrorMessage(error)}</p>}
  </div>
}
