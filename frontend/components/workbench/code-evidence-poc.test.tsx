import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import { CodeEvidencePanel } from "./code-evidence-panel"
import type { CodeEvidence } from "@/types/workbench.types"

const evidence: CodeEvidence = {
  kind: "code_audit", revisionId: "revision", fileSha256: "hash", fingerprint: "finding",
  path: "controller.go", startLine: 1, endLine: 2, snippet: "handler(input)", track: "DATAFLOW",
  symbol: "handler", entryPoint: "POST /search", trace: "request to query", recommendation: "bind parameters", verification: "source_only",
}

describe("code audit PoC", () => {
  it("renders raw HTTP with separate headers and body in a code block", () => {
    const raw = 'POST /search HTTP/1.1\nHost: <TARGET_HOST>\nContent-Type: application/json\n\n{"q":"fixture"}'
    render(<CodeEvidencePanel evidence={{ ...evidence, poc: `理论请求，未实际发送。\n\n\`\`\`http\n${raw}\n\`\`\`` }} />)
    const section = screen.getByRole("region", { name: "漏洞 PoC" })
    const code = section.querySelector("pre code.language-http")
    expect(code?.textContent).toBe(raw + "\n")
    expect(section.textContent).not.toContain("```http")
    expect(section.textContent).toContain("未实际发送")
  })

  it("shows a non-HTTP explanation without inventing a request", () => {
    render(<CodeEvidencePanel evidence={{ ...evidence, poc: "不适用：该问题为本地内存边界，没有 HTTP 入口。" }} />)
    const section = screen.getByRole("region", { name: "漏洞 PoC" })
    expect(section).toHaveTextContent("没有 HTTP 入口")
    expect(section.querySelector("pre")).toBeNull()
  })
})
