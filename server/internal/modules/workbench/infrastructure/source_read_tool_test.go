package infrastructure

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/tool"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

type pagedSourceFixture struct {
	sourceFixture
	ranges       [][2]int
	receiptError error
}

func (*pagedSourceFixture) SourceFile(_ context.Context, _ airuntime.TaskExecution, path string) (app.SourceFile, error) {
	return app.SourceFile{Path: path, Text: true, SHA256: strings.Repeat("a", 64), Content: []byte(strings.Repeat("line\n", 500))}, nil
}
func (f *pagedSourceFixture) RecordSourceRead(_ context.Context, _ airuntime.TaskExecution, _ string, start, end int) error {
	if f.receiptError != nil {
		return f.receiptError
	}
	f.ranges = append(f.ranges, [2]int{start, end})
	return nil
}
func (f *pagedSourceFixture) SourceReadCovered(_ context.Context, _ airuntime.TaskExecution, _ string, start, end int) (bool, error) {
	for _, span := range f.ranges {
		if span[0] <= start && span[1] >= end {
			return true, nil
		}
	}
	return false, nil
}

func TestReadToolRecordsOnlyReturnedRangeBeforeFinding(t *testing.T) {
	ctx := context.Background()
	store := &pagedSourceFixture{}
	policy := &StaticPolicy{store: store, source: app.ExecutionSource{RevisionID: "revision", AssetID: 42}}
	result, err := policy.readTool().Call(ctx, json.RawMessage(`{"path":"pom.xml","startLine":180,"endLine":420}`), nil)
	var page app.SourcePage
	if err != nil || result.IsError || json.Unmarshal([]byte(result.Flatten()), &page) != nil {
		t.Fatalf("oversized read failed: %s %v", result.Flatten(), err)
	}
	if page.EndLine != 379 || page.NextStartLine != 380 || len(store.ranges) != 1 || store.ranges[0] != [2]int{180, 379} {
		t.Fatalf("false read receipt: %+v %+v", page, store.ranges)
	}
	called := false
	finding := policy.findingTool(tool.Build(tool.Spec{Name: "report_finding", Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
		called = true
		return tool.Text("saved"), nil
	}}))
	input := json.RawMessage(`{"name":"fixture","vulnclass":"CONFIG","severity":"low","summary":"fixture","path":"pom.xml","startLine":400,"endLine":401,"track":"CONFIG","entryPoint":"build","trace":"configuration","recommendation":"fix","verification":"source_only","poc":"不适用：构建配置没有 HTTP 请求入口"}`)
	result, _ = finding.Call(ctx, input, nil)
	if called || !result.IsError {
		t.Fatal("unreturned lines admitted as finding evidence")
	}
	result, _ = policy.readTool().Call(ctx, json.RawMessage(`{"path":"pom.xml","startLine":380,"endLine":420}`), nil)
	if result.IsError {
		t.Fatal(result.Flatten())
	}
	result, _ = finding.Call(ctx, input, nil)
	if result.IsError || !called {
		t.Fatalf("continued read did not authorize evidence: %s", result.Flatten())
	}
	store.receiptError = errors.New("unavailable")
	result, _ = policy.readTool().Call(ctx, json.RawMessage(`{"path":"pom.xml","startLine":421,"endLine":500}`), nil)
	if !result.IsError || len(store.ranges) != 2 {
		t.Fatal("receipt failure returned success")
	}
}
