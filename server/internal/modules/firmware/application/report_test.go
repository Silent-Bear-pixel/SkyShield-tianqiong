package application

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestReportUsesBoundImageAndExplicitVerification(t *testing.T) {
	analysis, _ := json.Marshal(Analysis{Architecture: "ARM（ELF 头证据）", BuildDate: "未知", SystemStructure: "kernel + rootfs", Limitations: "硬件熔丝尚未验证"})
	b := Binding{Image: Image{DisplayName: "camera.bin", SHA256: strings.Repeat("a", 64), Size: 123}, Run: Run{CreatedAt: time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC), BaselineVersion: BaselineVersion, Analysis: analysis}}
	f := Finding{Name: "帧长度缺少边界检查", Severity: "high", Confidence: "medium", PoC: "```http\nPOST /frame HTTP/1.1\nHost: DEVICE\n\nFRAME\n```", Verification: "runtime_required", RuntimeNotes: "需在隔离设备确认可达性"}
	r := RenderReport(b, nil, []Finding{f}, nil)
	if r.Filename != "20261124T000000Z-camera.bin-安全测试报告.md" {
		t.Fatal(r.Filename)
	}
	for _, part := range []string{"## 1. 固件基本信息", "## 2. 系统结构", "## 3. 风险概览", "## 4. 漏洞/风险详情", "## 5. 利用链", "## 6. 其他情况说明", b.Image.SHA256, "123 字节", "未执行", "未检查", "EN 18031", "CRA"} {
		if !strings.Contains(r.Markdown, part) {
			t.Fatalf("missing %q", part)
		}
	}
	if strings.ContainsAny(ReportName("../bad\nname.bin", b.Run.CreatedAt), "/\\\n") {
		t.Fatal("unsafe download name")
	}
}
func TestCheckRequiresEvidenceAndValidBaseline(t *testing.T) {
	for _, c := range []CheckResult{{CheckID: "OTA-03", Status: "pass", Reason: "签名有效"}, {CheckID: "unknown-id", Status: "unknown", Reason: "缺少材料"}, {CheckID: "HW-01", Status: "unknown"}} {
		if c.Validate() == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
	if e := (CheckResult{CheckID: "HW-02", Status: "unknown", Reason: "需要实机读取熔丝"}).Validate(); e != nil {
		t.Fatal(e)
	}
	ids := map[string]bool{}
	for _, c := range Baseline {
		if ids[c.ID] || c.EvidenceRequirement == "" || len(c.Mappings) == 0 {
			t.Fatal("invalid baseline", c)
		}
		ids[c.ID] = true
	}
	for _, id := range []string{"NET-03", "WEB-01", "WEB-02", "WEB-03", "WEB-04", "WEB-05", "WEB-06", "OTA-01", "OTA-02", "OTA-03", "HW-02", "BLE-01", "LOGIC-01"} {
		if !ids[id] {
			t.Fatal("missing mandatory coverage", id)
		}
	}
}

func TestFirmwareReportPreservesCredentialsAndVerificationGaps(t *testing.T) {
	secret := "Fixture:p@$s&;='<>"
	poc := "```http\nPOST /login HTTP/1.1\nHost: device.example.invalid\nAuthorization: Bearer Fixture+/=\nCookie: session=FixtureCookie==; role=admin\n\npassword=" + secret + "\n```"
	finding := Finding{Name: "硬编码凭证", Severity: "high", Confidence: "medium", Location: "etc/auth.conf:12", Description: "password=" + secret, PoC: poc, Verification: "runtime_required", RuntimeNotes: "未验证凭证有效性", EvidenceIDs: []string{"fixture-evidence"}}
	report := RenderReport(Binding{Image: Image{DisplayName: "fixture.bin"}}, nil, []Finding{finding}, nil)
	for _, expected := range []string{secret, poc, "etc/auth.conf:12", "fixture-evidence", "未验证凭证有效性", "需进一步验证（未执行）"} {
		if !strings.Contains(report.Markdown, expected) {
			t.Fatalf("firmware report lost credential evidence: %q", expected)
		}
	}
	for _, check := range Baseline {
		if check.ID == "OS-03" || check.ID == "SECRET-01" {
			if !strings.Contains(check.EvidenceRequirement, "凭证原文") || strings.Contains(check.EvidenceRequirement, "需脱敏") {
				t.Fatalf("baseline still blocks credential presentation: %s", check.ID)
			}
		}
	}
}

func TestReportFormatsBarePoCAndExcludesMemoryReviewSection(t *testing.T) {
	poc := "POST /frame HTTP/1.1\r\nHost: fixture.invalid\r\nAuthorization: Bearer fixture<>\r\n\r\nframe=data"
	report := RenderReport(Binding{Image: Image{DisplayName: "camera.bin"}}, nil, []Finding{{Name: "缓冲区溢出", Severity: "high", Confidence: "high", PoC: poc}}, nil)
	for _, expected := range []string{"| **固件名称** | camera.bin |", "### 4.1 缓冲区溢出", "#### 证据", "```http\n" + poc + "\n```", "| 风险等级 | **高危** |"} {
		if !strings.Contains(report.Markdown, expected) {
			t.Fatalf("report lost formatted content: %q", expected)
		}
	}
	if strings.Contains(report.Markdown, "内存安全专项覆盖") {
		t.Fatal("internal memory review leaked into report")
	}
	malformed := "```python\nprint('unfinished fence')"
	if got := reportPoC(malformed); !strings.HasPrefix(got, "````text\n") || !strings.HasSuffix(got, "\n````") {
		t.Fatal("unclosed PoC fence would swallow following sections", got)
	}
}

func TestReportOmitsInternalCoverageButRetainsFindingAndMaterialGap(t *testing.T) {
	c := NewCoverage()
	c.Items["internal"] = CoverageItem{ID: "internal", Kind: "code", Status: "blocked", Path: "private-component-path", Summary: "internal-review-detail"}
	c.Review = &CoverageReview{Mode: "partial", Summary: "internal-queue-summary", Limitations: "Wi-Fi 接收回调尚未恢复，不能判定帧长度校验"}
	raw, _ := json.Marshal(map[string]any{"auditCoverage": c})
	finding := Finding{Name: "HTTP 请求长度校验缺失", EvidenceIDs: []string{"code-evidence"}, RuntimeNotes: "真实网络可达性待验证"}
	r := RenderReport(Binding{Run: Run{Analysis: raw}}, nil, []Finding{finding}, []Evidence{{ID: "code-evidence", Tool: "analyze_function"}})
	for _, forbidden := range []string{"组件与候选复核覆盖", "合规检查依据与标准映射", "证据索引", "检查依据和映射见第六章", "复核记录", "private-component-path", "internal-review-detail", "internal-queue-summary", "### 6.4"} {
		if strings.Contains(r.Markdown, forbidden) {
			t.Fatalf("internal work leaked into report: %s", forbidden)
		}
	}
	for _, required := range []string{finding.Name, "code-evidence", finding.RuntimeNotes, c.Review.Limitations, "部分覆盖", "### 6.1 分析局限与待验证事项"} {
		if !strings.Contains(r.Markdown, required) {
			t.Fatalf("report lost essential conclusion or evidence: %s", required)
		}
	}
}

func TestChatSummaryShowsRisksAndOutstandingProtocolsWithoutDumpingReport(t *testing.T) {
	c := NewCoverage()
	c.Review = &CoverageReview{Mode: "partial"}
	raw, _ := json.Marshal(map[string]any{"auditCoverage": c})
	b := Binding{Project: Project{ID: "project-fixture"}, Run: Run{ID: "run-fixture", Analysis: raw, Report: "FULL_REPORT_BODY"}}
	summary := ChatSummary(b, []Finding{{Name: "请求长度未校验", Severity: "high", Cause: "LONG_CAUSE", PoC: "LONG_POC"}})
	for _, required := range []string{"阶段结果", "高危：请求长度未校验", "Wi-Fi 帧", "HTTP 请求", "/firmware-audit/projects/project-fixture/runs/run-fixture/"} {
		if !strings.Contains(summary, required) {
			t.Fatal("missing actionable summary", required, summary)
		}
	}
	for _, forbidden := range []string{"FULL_REPORT_BODY", "LONG_CAUSE", "LONG_POC", "组件与候选复核覆盖"} {
		if strings.Contains(summary, forbidden) {
			t.Fatal("full report leaked into chat", summary)
		}
	}
}

func TestReportIncludesFullTaskFindingReportAndKeepsOriginalEvidence(t *testing.T) {
	detail := "## 根因与调用路径\n\n" + strings.Repeat("已保存的调用路径和边界分析。\n", 2000) +
		"\n```c\nif (length < capacity) { copy(dst, src, length); }\n```\n\n" +
		"| 参数 | 条件 |\n| --- | --- |\n| length | 需验证来源 |\n\n完整报告末尾的修复与验证要求。"
	findings := []Finding{
		{Name: "包含详细报告", Description: "原始漏洞描述", Cause: "原始产生原因", Location: "fixture.c:42", EvidenceIDs: []string{"fixture-evidence"}, PoC: "original reproduction", TaskReport: &FindingReport{Markdown: detail}},
		{Name: "尚无详细报告", Description: "仅有结构化证据", Recommendation: "保留修复建议"},
	}
	report := RenderReport(Binding{}, nil, findings, nil)
	if strings.Count(report.Markdown, detail) != 1 || strings.Count(report.Markdown, "#### 漏洞分析报告") != 1 {
		t.Fatal("task report was truncated, rewritten, duplicated or attached to the wrong finding")
	}
	for _, part := range []string{"原始漏洞描述", "原始产生原因", "fixture.c:42", "fixture-evidence", "original reproduction", "仅有结构化证据", "保留修复建议"} {
		if !strings.Contains(report.Markdown, part) {
			t.Fatalf("export lost original evidence %q", part)
		}
	}
	if strings.Index(report.Markdown, detail) > strings.Index(report.Markdown, "### 4.2 尚无详细报告") {
		t.Fatal("report was associated with another finding")
	}
}

func TestReportMatchesTaskFindingEvidenceVersionWarning(t *testing.T) {
	for _, test := range []struct {
		name    string
		report  *FindingReport
		warning bool
	}{
		{"missing", nil, false},
		{"empty", &FindingReport{Markdown: " \n", EvidenceVersion: 2}, false},
		{"current", &FindingReport{Markdown: "完整报告", EvidenceVersion: 2, ReportEvidenceVersion: 2}, false},
		{"outdated", &FindingReport{Markdown: "完整报告", EvidenceVersion: 2, ReportEvidenceVersion: 1}, true},
		{"unversioned", &FindingReport{Markdown: "完整报告", EvidenceVersion: 2, ReportEvidenceVersion: -1}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			report := RenderReport(Binding{}, nil, []Finding{{Name: "fixture", TaskReport: test.report}}, nil)
			if strings.Contains(report.Markdown, "报告待更新") != test.warning {
				t.Fatal("report warning diverged from the task's evidence version")
			}
		})
	}
}
