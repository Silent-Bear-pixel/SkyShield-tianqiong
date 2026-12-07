package application

import (
	"fmt"
	"net/url"
	"strings"
)

// The chat delivers conclusions and a report link, not a second copy of the
// full compliance matrix, evidence index and internal work log.
func ChatSummary(b Binding, findings []Finding) string {
	var out strings.Builder
	c := Coverage(b.Run.Analysis)
	if c.Review != nil && c.Review.Mode == "partial" {
		out.WriteString("已保存阶段结果记录（尚未最终复核）。\n\n")
	} else {
		out.WriteString("已保存固件安全分析报告。\n\n")
	}
	if len(findings) == 0 {
		out.WriteString("当前未登记证据充分的漏洞；未发现不代表不存在。\n\n")
	} else {
		fmt.Fprintf(&out, "登记 %d 项漏洞/风险，均为静态分析结论：\n\n", len(findings))
		for _, f := range findings {
			fmt.Fprintf(&out, "- %s：%s\n", reportSeverity(f.Severity), strings.Join(strings.Fields(f.Name), " "))
		}
		out.WriteString("\n")
	}
	pending := map[string]bool{}
	for _, surface := range PendingMemorySurfaces(b.Run.Analysis) {
		pending[surface.ID] = true
	}
	reviews := MemoryReviews(b.Run.Analysis)
	for _, surface := range []struct{ id, name string }{{"wifi", "Wi-Fi 帧"}, {"web", "HTTP 请求"}} {
		r := reviews[surface.id]
		if pending[surface.id] || r.Status == "blocked" {
			fmt.Fprintf(&out, "%s的内存边界分析尚未完成，不能排除溢出风险。\n\n", surface.name)
			continue
		}
		uncertain, risk := false, false
		for _, trace := range r.Traces {
			uncertain = uncertain || trace.Verdict == "unknown"
			risk = risk || trace.Verdict == "risk"
		}
		if risk {
			fmt.Fprintf(&out, "%s存在内存安全风险线索，运行时可达性与影响仍需验证。\n\n", surface.name)
		} else if uncertain {
			fmt.Fprintf(&out, "%s的部分内存边界尚未判定，需继续核实。\n\n", surface.name)
		}
	}
	if b.Project.ID != "" && b.Run.ID != "" {
		fmt.Fprintf(&out, "[查看完整报告与下载](/firmware-audit/projects/%s/runs/%s/)", url.PathEscape(b.Project.ID), url.PathEscape(b.Run.ID))
	}
	return strings.TrimSpace(out.String())
}
