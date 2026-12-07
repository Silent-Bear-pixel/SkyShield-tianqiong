package application

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestReportUsesSkillSectionsAndNeverClaimsRuntimeVerification(t *testing.T) {
	evidence, _ := json.Marshal(CodeEvidence{Kind: CodeAudit, Path: "src/auth.go", StartLine: 5, EndLine: 9, Snippet: "findByID(id)", Track: "AUTHZ", Trace: "请求主体→对象查询，缺少租户条件", EntryPoint: "GET /records", Recommendation: "增加组织约束", Verification: "runtime_required", FindingReportFields: FindingReportFields{PoC: "GET /records HTTP/1.1\nHost: <TARGET_HOST>\n\n", DefenseAnalysis: "入口鉴权未覆盖对象归属", ExploitChain: "不适用（单点问题）"}})
	report := RenderAuditReport(Project{DisplayName: "订单/项目", OrganizationName: "研发"}, Run{TaskID: 42, Status: "done", CreatedAt: time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)}, Revision{ID: "revision", FileCount: 2}, []Finding{{ID: 7, DisplayName: "对象授权缺失", VulnClass: "AUTHZ", Severity: "medium", Summary: "缺少组织校验", Evidence: evidence}})
	for _, section := range []string{"## 0. 授权声明", "### 0.1 测试账号与凭据处理", "## 1. 概述", "## 2. 风险概要", "## 3. 漏洞详情", "## 4. 修复优先级建议", "## 5. 加固通用建议", "## 6. 附录", "#### 1. 漏洞名称", "#### 2. 产生原因 / 代码位置", "#### 3. 漏洞 PoC", "#### 4. 测试环境验证结果", "#### 5. 修复建议", "#### 6. 利用链", "AUTHZ-007", "源码无法判定，需运行时验证", "findByID(id)", "```http\nGET /records HTTP/1.1"} {
		if !strings.Contains(report.Markdown, section) {
			t.Fatalf("missing %s", section)
		}
	}
	if strings.Contains(report.Markdown, "已验证可利用") || strings.Contains(report.Filename, "/") {
		t.Fatal("fabricated runtime claim or unsafe filename")
	}
}

func TestReportAndFindingPreserveCredentialEvidence(t *testing.T) {
	// Synthetic values exercise characters previously truncated by the redactor.
	snippet := "password = \"Fixture:p@$s&;='<>\\\\\"\nshadow = '$6$FixtureSalt$FixtureHash'\n-----BEGIN PRIVATE KEY-----\nFixtureOnly+/=\n-----END PRIVATE KEY-----"
	poc := "POST /login HTTP/1.1\nHost: device.example.invalid\nAuthorization: Bearer Fixture-Token+/=\nCookie: session=Fixture+Cookie==; mode=admin\nX-API-Key: Fixture-API-Key\nContent-Type: application/json\n\n{\"password\":\"Fixture:p@$s&;='<>\",\"api_key\":\"Fixture-Key\",\"unknown_token\":\"<MISSING>\"}"
	evidence, _ := json.Marshal(CodeEvidence{Kind: CodeAudit, Path: "config/auth.conf", StartLine: 12, EndLine: 17, Snippet: snippet, Verification: "source_only", FindingReportFields: FindingReportFields{PoC: poc}})
	finding := Finding{ID: 1, DisplayName: "硬编码凭证", VulnClass: "SECRET", Severity: "high", Evidence: evidence}
	presented := PresentCodeFinding(finding)
	var result CodeEvidence
	if err := json.Unmarshal(presented.Evidence, &result); err != nil {
		t.Fatal(err)
	}
	if result.Snippet != snippet || !strings.Contains(result.PoC, poc) || string(finding.Evidence) != string(evidence) {
		t.Fatal("finding presentation changed credential bytes or stored evidence")
	}
	report := RenderAuditReport(Project{DisplayName: "fixture"}, Run{}, Revision{}, []Finding{finding})
	for _, value := range []string{snippet, poc, "config/auth.conf:12", "未验证凭证有效性或执行登录"} {
		if !strings.Contains(report.Markdown, value) {
			t.Fatalf("report lost credential evidence or provenance: %q", value)
		}
	}
	if strings.Contains(report.Markdown, "<REDACTED>") {
		t.Fatal("report still forces credential masking")
	}
}
