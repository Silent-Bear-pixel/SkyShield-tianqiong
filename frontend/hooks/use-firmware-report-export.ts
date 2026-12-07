"use client"

import { useRef, useState } from "react"
import { FirmwareService } from "@/services/firmware.service"
import type { FirmwareReportFormat } from "@/types/firmware.types"

export function useFirmwareReportExport(project: string, run: string, ready: boolean) {
  const [pending, setPending] = useState<FirmwareReportFormat | null>(null)
  const [error, setError] = useState<unknown>(null)
  const inFlight = useRef(false)
  const download = async (format: FirmwareReportFormat) => {
    if (inFlight.current) return
    inFlight.current = true
    setPending(format)
    setError(null)
    try {
      const report = format === "pdf"
        ? await FirmwareService.reportPDF(project, run, !ready)
        : await FirmwareService.report(project, run, !ready)
      const blob = "blob" in report ? report.blob : new Blob([report.markdown], { type: "text/markdown;charset=utf-8" })
      const url = URL.createObjectURL(blob)
      const link = document.createElement("a")
      link.href = url
      link.download = report.filename
      document.body.appendChild(link)
      try { link.click() } finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000) }
    } catch (e) { setError(e) }
    finally { inFlight.current = false; setPending(null) }
  }
  return { download, pending, error }
}
