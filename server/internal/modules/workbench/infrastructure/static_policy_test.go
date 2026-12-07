package infrastructure

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/tool"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

type sourceFixture struct{ read bool }

func (*sourceFixture) EnsureAuditIntent(context.Context, airuntime.TaskExecution, string) (int64, error) {
	return 42, nil
}

func (*sourceFixture) ExecutionSource(context.Context, airuntime.TaskExecution) (app.ExecutionSource, error) {
	return app.ExecutionSource{}, nil
}
func (*sourceFixture) SourceFiles(context.Context, airuntime.TaskExecution, string, string) ([]app.SourceFile, error) {
	return []app.SourceFile{}, nil
}
func (*sourceFixture) SourceFile(_ context.Context, _ airuntime.TaskExecution, path string) (app.SourceFile, error) {
	return app.SourceFile{Path: path, Text: true, SHA256: strings.Repeat("a", 64), Content: []byte("request\nsink(request)\n")}, nil
}
func TestStaticPolicyExcludesAllHostCapabilities(t *testing.T) {
	p := &StaticPolicy{store: &sourceFixture{}}
	dangerous := []string{"Bash", "Read", "Write", "Edit", "WebFetch", "shell_open", "Task", "record_intelligence", "mcp__fs__read", "traffic_send", "create_custom_tool", "execute_extra_tool", "Skill"}
	base := []tool.CoreTool{tool.Build(tool.Spec{Name: "record_fact"})}
	for _, name := range dangerous {
		base = append(base, tool.Build(tool.Spec{Name: name}))
	}
	for _, role := range []string{"planner", "worker", "goals", "mainagent"} {
		items := p.TransformTools(context.Background(), role, base)
		for _, item := range items {
			for _, name := range dangerous {
				if item.Name() == name {
					t.Fatalf("%s admits %s", role, name)
				}
			}
		}
	}
}
func TestFindingRequiresReadAndUsesServerOwnedEvidence(t *testing.T) {
	p := &StaticPolicy{store: &sourceFixture{}, source: app.ExecutionSource{RevisionID: "version", AssetID: 42}}
	called := false
	wrapped := p.findingTool(tool.Build(tool.Spec{Name: "report_finding", Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		called = true
		var payload struct {
			Evidence string                                                 `json:"evidence"`
			Assets   []int                                                  `json:"asset_ids"`
			Intent   int64                                                  `json:"intent_id"`
			Fact     struct{ Summary, Detail, Evidence, Confidence string } `json:"supporting_fact"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(payload.Evidence, "sink(request)") || len(payload.Assets) != 1 || payload.Assets[0] != 42 {
			t.Fatalf("untrusted evidence %s", raw)
		}
		if payload.Intent != 42 || payload.Fact.Detail != "sink(request)" || payload.Fact.Confidence != "observed" || payload.Fact.Evidence == "" {
			t.Fatal("finding lost observed source fact or audit intent")
		}
		return tool.Text("saved"), nil
	}}))
	input := json.RawMessage(`{"name":"finding","vulnclass":"SQLI","severity":"high","summary":"unsafe SQL","path":"a.go","startLine":2,"endLine":2,"track":"DATAFLOW","entryPoint":"GET /a","trace":"input reaches SQL","recommendation":"bind parameters","verification":"source_only","poc":"GET /a HTTP/1.1\nHost: <TARGET_HOST>\n\n"}`)
	_, _ = wrapped.Call(context.Background(), input, nil)
	if called {
		t.Fatal("unread finding accepted")
	}
	_, _ = p.readTool().Call(context.Background(), json.RawMessage(`{"path":"a.go","startLine":1,"endLine":2}`), nil)
	_, _ = wrapped.Call(context.Background(), input, nil)
	if !called {
		t.Fatal("read evidence not accepted")
	}
}

func (f *sourceFixture) RecordSourceRead(context.Context, airuntime.TaskExecution, string, int, int) error {
	f.read = true
	return nil
}
func (f *sourceFixture) SourceReadCovered(context.Context, airuntime.TaskExecution, string, int, int) (bool, error) {
	return f.read, nil
}

func TestFindingChineseSeverityAndPriorTurnRead(t *testing.T) {
	store := &sourceFixture{}
	first := &StaticPolicy{store: store}
	_, _ = first.readTool().Call(context.Background(), json.RawMessage(`{"path":"a.go","startLine":1,"endLine":2}`), nil)
	next := &StaticPolicy{store: store, source: app.ExecutionSource{RevisionID: "fixed", AssetID: 42}}
	called := false
	original := tool.Build(tool.Spec{Name: "report_finding", Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		var input struct {
			Severity string
			Evidence string
		}
		if err := json.Unmarshal(raw, &input); err != nil {
			t.Fatal(err)
		}
		if input.Severity != "medium" || !strings.Contains(input.Evidence, "GET /records HTTP/1.1") {
			t.Fatalf("lost normalized/report fields: %s", raw)
		}
		called = true
		return tool.Text("saved"), nil
	}})
	input := json.RawMessage(`{"name":"授权缺失","vulnclass":"AUTHZ","severity":"中","summary":"未校验资源所有者","path":"a.go","startLine":2,"endLine":2,"track":"AUTHZ","entryPoint":"GET /records","trace":"调用方到资源缺少强制点","recommendation":"按组织及主体查询","verification":"source_only","poc":"GET /records HTTP/1.1\nHost: <TARGET_HOST>\n\n"}`)
	_, err := next.findingTool(original).Call(context.Background(), input, nil)
	if err != nil || !called {
		t.Fatalf("a new turn rejected prior immutable-source read: %v", err)
	}
	called = false
	bad := json.RawMessage(strings.Replace(string(input), `"severity":"中"`, `"severity":"unknown"`, 1))
	result, _ := next.findingTool(original).Call(context.Background(), bad, nil)
	if called || !strings.Contains(resultText(result), "severity") {
		t.Fatal("missing actionable severity error")
	}
}

func resultText(result tool.Result) string { raw, _ := json.Marshal(result); return string(raw) }

func TestFindingRequiresRawHTTPPoCAndCanRecover(t *testing.T) {
	p := &StaticPolicy{store: &sourceFixture{read: true}, source: app.ExecutionSource{RevisionID: "fixed", AssetID: 42}}
	called := 0
	wrapper := p.findingTool(tool.Build(tool.Spec{Name: "report_finding", Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		called++
		var input struct{ Evidence string }
		_ = json.Unmarshal(raw, &input)
		var evidence app.CodeEvidence
		_ = json.Unmarshal([]byte(input.Evidence), &evidence)
		if !strings.Contains(evidence.PoC, "```http\nGET /records HTTP/1.1") {
			t.Fatal("saved finding did not contain a raw request")
		}
		return tool.Text("saved"), nil
	}}))
	in := app.CodeFindingInput{Name: "fixture", VulnClass: "AUTHZ", Severity: "medium", Summary: "fixture", Path: "a.go", StartLine: 2, EndLine: 2, Track: "AUTHZ", EntryPoint: "GET /records", Trace: "request to records", Recommendation: "check ownership", Verification: "source_only"}
	for _, poc := range []string{"", "curl https://example.invalid/records", "```http\nGET /records HTTP/1.1\n\n```"} {
		in.PoC = poc
		raw, _ := json.Marshal(in)
		result, err := wrapper.Call(context.Background(), raw, nil)
		if err != nil || !result.IsError || called != 0 || !strings.Contains(result.Flatten(), "poc") {
			t.Fatalf("invalid PoC was saved: %s %v", result.Flatten(), err)
		}
	}
	in.PoC = "GET /records HTTP/1.1\nHost: <TARGET_HOST>\n\n"
	raw, _ := json.Marshal(in)
	result, err := wrapper.Call(context.Background(), raw, nil)
	if err != nil || result.IsError || called != 1 {
		t.Fatalf("corrected PoC was rejected: %s %v", result.Flatten(), err)
	}
}
