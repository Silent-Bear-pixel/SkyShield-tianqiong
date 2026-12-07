package infrastructure

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/tool"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

func TestAuditFactsBindSingleAndBatchToCurrentPurpose(t *testing.T) {
	p := &StaticPolicy{store: &sourceFixture{}, workflow: &auditWorkflow{mode: "audit", phase: "DATAFLOW"}}
	var saved map[string]json.RawMessage
	base := tool.Build(tool.Spec{Name: "record_fact", Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		_ = json.Unmarshal(raw, &saved)
		return tool.Text("saved"), nil
	}})
	wrapped := auditFactTool{CoreTool: base, policy: p}
	for _, raw := range []string{`{"summary":"observed input"}`, `{"facts":[{"summary":"a"},{"summary":"b","intent_id":17}]}`} {
		result, err := wrapped.Call(context.Background(), json.RawMessage(raw), nil)
		if err != nil || result.IsError {
			t.Fatal(result.Flatten(), err)
		}
		if values, ok := saved["facts"]; ok {
			var batch []struct {
				Intent int64 `json:"intent_id"`
			}
			_ = json.Unmarshal(values, &batch)
			if batch[0].Intent != 42 || batch[1].Intent != 17 {
				t.Fatal("lost batch provenance")
			}
		} else if string(saved["intent_id"]) != "42" {
			t.Fatal("main chat fact has no intent")
		}
	}
	p.workflow = nil
	saved = nil
	result, _ := wrapped.Call(context.Background(), json.RawMessage(`{"summary":"unknown purpose"}`), nil)
	if !result.IsError || saved != nil {
		t.Fatal("unbound fact admitted")
	}
}

func TestAuditKeepsIndependentPurposesAndSharedFacts(t *testing.T) {
	p := &StaticPolicy{store: &sourceFixture{read: true}, source: app.ExecutionSource{RevisionID: "fixed", AssetID: 42}}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{IntentID: 77})
	var saved []struct {
		Intent int64   `json:"intent_id"`
		Facts  []int64 `json:"fact_ids"`
	}
	base := tool.Build(tool.Spec{Name: "report_finding", Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		var item struct {
			Intent int64   `json:"intent_id"`
			Facts  []int64 `json:"fact_ids"`
		}
		if err := json.Unmarshal(raw, &item); err != nil {
			t.Fatal(err)
		}
		saved = append(saved, item)
		return tool.Text("saved"), nil
	}})
	for _, purpose := range []int64{17, 23} {
		in := app.CodeFindingInput{Name: "fixture", VulnClass: "AUTHZ", Severity: "medium", Summary: "fixture", Path: "a.go", StartLine: 2, EndLine: 2, Track: "AUTHZ", EntryPoint: "GET /records", Trace: "request to records", Recommendation: "check ownership", Verification: "source_only", IntentID: purpose, FactIDs: []int64{101, 102}}
		in.PoC = "GET /records HTTP/1.1\nHost: <TARGET_HOST>\n\n"
		raw, _ := json.Marshal(in)
		result, err := p.findingTool(base).Call(ctx, raw, nil)
		if err != nil || result.IsError {
			t.Fatal(result.Flatten(), err)
		}
	}
	if len(saved) != 2 || saved[0].Intent != 17 || saved[1].Intent != 23 {
		t.Fatal("explicit purposes collapsed into the worker or phase intent", saved)
	}
	for _, finding := range saved {
		if len(finding.Facts) != 2 || finding.Facts[0] != 101 || finding.Facts[1] != 102 {
			t.Fatal("shared support lost", saved)
		}
	}
	if id, err := p.auditIntent(ctx, 0, ""); err != nil || id != 77 {
		t.Fatal("worker fallback lost", id, err)
	}
}
