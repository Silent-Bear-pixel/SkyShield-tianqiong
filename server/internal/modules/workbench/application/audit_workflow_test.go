package application

import (
	"strings"
	"testing"
)

func TestAuditCheckpointRequiresCoverageAndReviewBeforeReport(t *testing.T) {
	items := []AuditCheckpoint{}
	report := ""
	for _, i := range []string{"0", "1", "2", "3", "4", "5", "6"} {
		report += "## " + i + ". 测试章节\n真实证据和覆盖限制。\n"
	}
	if ValidateAuditCheckpoint(items, AuditCheckpoint{Phase: "REPORT", Status: "reviewed", Summary: report}) == nil {
		t.Fatal("premature report accepted")
	}
	for _, phase := range AuditPhases {
		next := AuditCheckpoint{Phase: phase, Status: "reviewed", Summary: "实际读取的模块和证据位置 src/main.go:1-2"}
		if phase == "MEMORY" {
			next.Status = "not_applicable"
			next.Summary = "托管语言，无手工分配与释放；src/main.go:1-2"
		}
		if phase == "REPORT" {
			next.Summary = report
		}
		if err := ValidateAuditCheckpoint(items, next); err != nil {
			t.Fatal(phase, err)
		}
		items = append(items, next)
	}
	if len(PendingAuditPhases(items)) != 0 {
		t.Fatal("completed coverage remains pending")
	}
	bad := items[len(items)-1]
	bad.Summary = strings.ReplaceAll(report, "## 6", "附录")
	if ValidateAuditCheckpoint(items, bad) == nil {
		t.Fatal("report without appendix accepted")
	}
	bad.Status = "blocked"
	if ValidateAuditCheckpoint(items, bad) == nil {
		t.Fatal("skipped final report accepted")
	}
	bad.Status = "reviewed"
	bad.Summary = strings.Replace(report, "## 4", "#### 3. 漏洞 PoC\n```bash\ncurl https://example.invalid/records\n```\n## 4", 1)
	if err := ValidateAuditCheckpoint(items, bad); err == nil || !strings.Contains(err.Error(), "HTTP raw") {
		t.Fatal("final checkpoint accepted a command PoC", err)
	}
}
