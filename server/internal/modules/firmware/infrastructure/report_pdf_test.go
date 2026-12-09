package infrastructure

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

func TestReportHTMLRendersMarkdownAndBlocksActiveContent(t *testing.T) {
	page, err := reportHTML(app.Report{Filename: "测试报告.md", Markdown: "# 测试报告\n\n| 项目 | 内容 |\n|---|---|\n| 固件 | camera.bin |\n\n```http\nGET /?a=<fixture> HTTP/1.1\n```\n\n<script>fetch('/private')</script>\n![remote](http://example.invalid/pixel)"})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"<table>", "<pre><code class=\"language-http\">", "&lt;fixture&gt;", "Content-Security-Policy", "img-src 'none'", "script-src 'none'", "size: A4", "counter(page)"} {
		if !bytes.Contains(page, []byte(value)) {
			t.Fatalf("missing %q", value)
		}
	}
	if bytes.Contains(page, []byte("<script>")) {
		t.Fatal("active report HTML admitted")
	}
}

func TestReportPDFRealBrowser(t *testing.T) {
	if os.Getenv("SKYSHIELD_TEST_REPORT_PDF") != "1" {
		t.Skip("set SKYSHIELD_TEST_REPORT_PDF=1 for a real browser export")
	}
	var requests atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { requests.Add(1); w.WriteHeader(http.StatusNoContent) }))
	defer trap.Close()
	findingReport := &app.FindingReport{Markdown: "## AI 任务中的完整分析\n\nTASK_REPORT_FULL_BEGIN\n\n完整输入路径、证据说明及修复建议。\n\n```c\nif (length < capacity) { copy(dst, src, length); }\n```\n\nTASK_REPORT_FULL_END"}
	report := app.RenderReport(app.Binding{Image: app.Image{DisplayName: "隔离样例-camera.bin", SHA256: strings.Repeat("a", 64), Size: 4096}, Run: app.Run{BaselineVersion: app.BaselineVersion}}, nil,
		[]app.Finding{{Name: "示例：缓冲区边界检查缺失", Severity: "high", Confidence: "medium", Verification: "runtime_required", Description: "从已保存的静态代码中观察到长度传递与目标容量检查不一致。", Cause: "写入前未见完整长度检查，仍需确认调用路径可达性。", Location: "src/frame.c:128", Impact: "可能造成进程崩溃，实际影响需进一步验证。", PoC: "POST /frame HTTP/1.1\nHost: isolated.example.invalid\nAuthorization: Bearer Fixture<>\n\nframe=example", Recommendation: "在写入之前校验长度、容量和整数运算边界。", RuntimeNotes: "当前仅为隔离报告样例，未执行任何复现请求。", EvidenceIDs: []string{"fixture-evidence-1"}, TaskReport: findingReport}},
		[]app.Evidence{{ID: "fixture-evidence-1", Tool: "ghidra", Status: "complete", SHA256: strings.Repeat("b", 64), TargetSHA256: strings.Repeat("a", 64)}})
	report.Markdown += "\n![不应加载的远程图像](" + trap.URL + "/pixel)\n\n<script>fetch('" + trap.URL + "/script')</script>\n"
	pdf, err := (&ReportPDF{}).Render(context.Background(), report)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) || len(pdf) < 5000 {
		t.Fatal("invalid PDF output")
	}
	if requests.Load() != 0 {
		t.Fatal("report rendering accessed an external URL")
	}
	if destination := os.Getenv("SKYSHIELD_TEST_REPORT_OUTPUT"); destination != "" {
		if err = os.MkdirAll(destination, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string][]byte{"fixture.pdf": pdf, "fixture.md": []byte(report.Markdown)} {
			if err = os.WriteFile(filepath.Join(destination, name), content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
