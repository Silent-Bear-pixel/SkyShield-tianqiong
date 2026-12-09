package application

import "strings"

// FindingReport is the same saved report and evidence revision displayed by
// the AI task's finding detail. It is joined at read time so historical exports
// also include reports written after the firmware audit was saved.
type FindingReport struct {
	Markdown              string
	EvidenceVersion       int64
	ReportEvidenceVersion int64
}

func writeFindingReport(out *strings.Builder, report *FindingReport) {
	if report == nil || strings.TrimSpace(report.Markdown) == "" {
		return
	}
	out.WriteString("#### 漏洞分析报告\n\n")
	if report.ReportEvidenceVersion < report.EvidenceVersion {
		out.WriteString("> **报告待更新：** 关联证据已更新，报告可能需要重新生成。\n\n")
	}
	// Preserve the full saved Markdown, including code, tables and reproduction
	// steps. Do not summarize or regenerate the task's analysis during export.
	out.WriteString(report.Markdown)
	out.WriteString("\n\n")
}
