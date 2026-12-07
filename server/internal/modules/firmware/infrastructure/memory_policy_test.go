package infrastructure

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/tool"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

type memoryPolicyStore struct{ app.Store }

func (memoryPolicyStore) EnsureCoverage(context.Context, airuntime.TaskExecution) error { return nil }

func (memoryPolicyStore) EnsureAuditGoal(context.Context, airuntime.TaskExecution) (int64, error) {
	return 7, nil
}

func (memoryPolicyStore) Binding(context.Context, airuntime.TaskExecution) (app.Binding, error) {
	return app.Binding{}, nil
}
func (memoryPolicyStore) Checks(context.Context, int, string, string) ([]app.CheckResult, error) {
	return []app.CheckResult{}, nil
}

func TestInitialWorkflowProactivelyReturnsMemoryWork(t *testing.T) {
	p := &Policy{app: &app.Facade{Store: memoryPolicyStore{}}, seen: map[string]bool{}}
	for _, candidate := range p.TransformTools(context.Background(), "mainagent", nil) {
		if candidate.Name() != "firmware_workflow" {
			continue
		}
		r, err := candidate.Call(context.Background(), json.RawMessage(`{"action":"start"}`), nil)
		if err != nil || r.IsError {
			t.Fatal(err, r)
		}
		raw, _ := json.Marshal(r)
		for _, want := range []string{"pendingMemory", "wifi", "binary", "Action", "firmware_memory_review"} {
			if !strings.Contains(string(raw), want) {
				t.Fatalf("first analysis did not receive %s", want)
			}
		}
		return
	}
	t.Fatal("workflow tool absent")
}

func TestFirmwareFactRequiresIntentIncludingBatch(t *testing.T) {
	called := false
	base := tool.Build(tool.Spec{Name: "record_fact", Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
		called = true
		return tool.Text("saved"), nil
	}})
	wrapper := &firmwareFactTool{CoreTool: base}
	for _, raw := range []string{`{"summary":"unlinked"}`, `{"facts":[{"intent_id":1},{"summary":"unlinked"}]}`, `{"intent_id":"1oops"}`} {
		r, _ := wrapper.Call(context.Background(), json.RawMessage(raw), nil)
		if !r.IsError || called {
			t.Fatal("saved orphan fact", raw)
		}
	}
	r, _ := wrapper.Call(context.Background(), json.RawMessage(`{"intent_id":12,"facts":[{"summary":"linked"}]}`), nil)
	if r.IsError || !called {
		t.Fatal("valid batch rejected")
	}
}
