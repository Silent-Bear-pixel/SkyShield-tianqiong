import { codeEvidenceSchema } from "@/lib/code-audit-evidence"
import type { CodeEvidence } from "@/types/workbench.types"
import { textRole } from "@/lib/typography"
import { Markdown } from "@/components/settings/ai/artex-markdown"

export function CodeEvidencePanel({ evidence }: { evidence: CodeEvidence }) {
  return (
    <div className="flex min-w-0 flex-col gap-2">
      <p className={textRole.metadataValue}>
        {evidence.path}:{evidence.startLine}–{evidence.endLine} ·{" "}
        {evidence.track} ·{" "}
        {evidence.verification === "source_only"
          ? "仅源码确认，未运行时验证"
          : "需要运行时验证"}
      </p>
      <p className={textRole.helperText}>
        源码版本 {evidence.revisionId} · 文件 SHA-256 {evidence.fileSha256}
      </p>
      <pre className="max-h-80 overflow-auto rounded-md bg-muted p-3 text-sm">
        <code>{evidence.snippet}</code>
      </pre>
      <p className="whitespace-pre-wrap">入口：{evidence.entryPoint}</p>
      <p className="whitespace-pre-wrap">证据链：{evidence.trace}</p>
      <p className="whitespace-pre-wrap">修复建议：{evidence.recommendation}</p>
      {evidence.poc && <section aria-label="漏洞 PoC"><p className="mb-1 font-medium">漏洞 PoC（未实际发送）</p><Markdown text={evidence.poc} /></section>}
      {[["语言",evidence.language],["CWE",evidence.cwe],["防护 / 绕过分析",evidence.defenseAnalysis],["未验证原因",evidence.runtimeNotes],["业务/API 语义",evidence.businessEvidence],["内存生命周期",evidence.memoryEvidence],["利用链",evidence.exploitChain]].filter(([,value]) => value).map(([label,value]) => <p key={label} className="whitespace-pre-wrap">{label}：{value}</p>)}
    </div>
  )
}

export function CodeFindingEvidence({ raw }: { raw?: string }) {
  let value: unknown
  try { value = JSON.parse(raw ?? "") } catch { value = null }
  const evidence = codeEvidenceSchema.safeParse(value)
  return evidence.success ? <CodeEvidencePanel evidence={evidence.data} /> : <p className="text-sm text-muted-foreground">暂无有效源码证据。</p>
}
