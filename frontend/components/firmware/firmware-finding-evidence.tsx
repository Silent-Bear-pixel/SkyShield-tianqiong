"use client"

import type { FirmwareFinding } from "@/types/firmware.types"

export function FirmwareFindingEvidence({ raw = "" }: { raw?: string }) {
  let finding: FirmwareFinding | undefined
  try {
    const envelope = JSON.parse(raw)
    if (envelope.kind === "firmware_audit" && envelope.finding && typeof envelope.finding === "object") finding = envelope.finding
  } catch { /* Show the original evidence if it has an older format. */ }
  if (!finding) return <pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-3 text-xs">{raw || "暂无证据"}</pre>
  const fields = [["可信度", finding.confidence], ["位置", finding.location], ["漏洞描述", finding.description], ["产生原因", finding.cause], ["影响", finding.impact], ["修复建议", finding.recommendation], ["待进一步验证", finding.runtimeNotes]]
  return <div className="mt-2 space-y-3 text-sm">
    <p className="text-muted-foreground">静态分析结论 · 复现材料未执行</p>
    <dl className="space-y-2">{fields.map(([label, value]) => <div key={label}><dt className="font-medium">{label}</dt><dd className="whitespace-pre-wrap break-all text-muted-foreground">{typeof value === "string" ? value : "未说明"}</dd></div>)}</dl>
    <div><p className="font-medium">证据编号</p><p className="break-all font-mono text-xs">{Array.isArray(finding.evidenceIds) ? finding.evidenceIds.filter(id => typeof id === "string").join(" · ") : "未提供"}</p></div>
    <div><p className="font-medium">复现材料（未执行）</p><pre className="mt-1 max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-3 text-xs">{typeof finding.poc === "string" ? finding.poc : "未提供"}</pre></div>
  </div>
}
