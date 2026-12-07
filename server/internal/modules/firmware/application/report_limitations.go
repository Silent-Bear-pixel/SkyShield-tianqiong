package application

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Internal work items stay in the workbench. A delivered report still needs a
// short, honest statement of incomplete analysis and its material limitations.
func writeAuditLimitations(out *strings.Builder, raw json.RawMessage) {
	c := Coverage(raw)
	counts := c.Counts()
	partial := c.Version == 0 || counts["blocked"] > 0 || counts["pending"] > 0 || len(c.MemoryRecheck) > 0
	for _, review := range MemoryReviews(raw) {
		partial = partial || review.Status == "blocked"
		for _, trace := range review.Traces {
			partial = partial || trace.Verdict == "unknown"
		}
	}
	if c.Review != nil && c.Review.Mode == "partial" {
		out.WriteString("**阶段结果记录（尚未最终复核）。**\n\n")
		partial = true
	}
	if partial {
		out.WriteString("**分析状态：部分覆盖，仍有未完成或未判定路径。** 未验证项不能视为安全。\n\n")
	}
	var a Analysis
	_ = json.Unmarshal(raw, &a)
	if c.Review != nil && strings.TrimSpace(c.Review.Limitations) != "" && strings.TrimSpace(c.Review.Limitations) != strings.TrimSpace(a.Limitations) {
		fmt.Fprintf(out, "**关键验证缺口：** %s\n\n", c.Review.Limitations)
	}
}
