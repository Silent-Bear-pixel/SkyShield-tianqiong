package infrastructure

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/tool"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

type workflowFixture struct {
	sourceFixture
	items []app.AuditCheckpoint
}

func (f *workflowFixture) AuditCheckpoints(context.Context, airuntime.TaskExecution) ([]app.AuditCheckpoint, error) {
	return append([]app.AuditCheckpoint(nil), f.items...), nil
}
func (f *workflowFixture) WriteAuditCheckpoint(_ context.Context, _ airuntime.TaskExecution, next *app.AuditCheckpoint, _ bool) error {
	if next == nil {
		if len(f.items) == 0 {
			for _, phase := range app.AuditPhases {
				f.items = append(f.items, app.AuditCheckpoint{Phase: phase, Status: "pending"})
			}
		}
		return nil
	}
	if err := app.ValidateAuditCheckpoint(f.items, *next); err != nil {
		return err
	}
	for i := range f.items {
		if f.items[i].Phase == next.Phase {
			f.items[i] = *next
		}
	}
	return nil
}

func TestAuditWorkflowResumesProgressAndStopsOnRepeatedStall(t *testing.T) {
	ctx := context.Background()
	store := &workflowFixture{}
	p := &StaticPolicy{store: store}
	if err := p.BeginChat(ctx); err != nil {
		t.Fatal(err)
	}
	result, _ := p.workflowTool().Call(ctx, json.RawMessage(`{"action":"start"}`), nil)
	if result.IsError {
		t.Fatal(resultText(result))
	}
	_, _ = p.workflowTool().Call(ctx, json.RawMessage(`{"action":"checkpoint","phase":"PROFILE","status":"reviewed","summary":"审查 src/main.go 1–2 行，包含一个入口模块"}`), nil)
	resumed := &StaticPolicy{store: store}
	_ = resumed.BeginChat(ctx)
	_, _ = resumed.workflowTool().Call(ctx, json.RawMessage(`{"action":"start"}`), nil)
	if store.items[0].Status != "reviewed" {
		t.Fatal("resume lost completed profile")
	}
	for i := 0; i < 3; i++ {
		next, err := resumed.ChatContinuation(ctx)
		if err != nil || next == "" {
			t.Fatal("stopped early", i, err)
		}
	}
	if _, err := resumed.ChatContinuation(ctx); err == nil {
		t.Fatal("infinite no-progress continuation")
	}
	result, _ = resumed.workflowTool().Call(ctx, json.RawMessage(`{"action":"answer"}`), nil)
	if !result.IsError {
		t.Fatal("active audit escaped through answer mode")
	}
}

func TestAuditWorkflowQuestionDoesNotRestartAudit(t *testing.T) {
	ctx := context.Background()
	store := &workflowFixture{}
	p := &StaticPolicy{store: store}
	_ = p.BeginChat(ctx)
	_, _ = p.workflowTool().Call(ctx, json.RawMessage(`{"action":"answer"}`), nil)
	next, err := p.ChatContinuation(ctx)
	if err != nil || next != "" || len(store.items) > 0 {
		t.Fatal("question started full audit", err)
	}
}

func TestSourceProgressBetweenStopsDoesNotTripCheckpointOnlyGuard(t *testing.T) {
	ctx := context.Background()
	p := &StaticPolicy{store: &workflowFixture{}}
	_ = p.BeginChat(ctx)
	_, _ = p.workflowTool().Call(ctx, json.RawMessage(`{"action":"start"}`), nil)
	// Replay the production failure: two early prose-only stops, followed by
	// many real source calls without a checkpoint, then another model stop.
	for i := 0; i < 2; i++ {
		if _, err := p.ChatContinuation(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var search tool.CoreTool
	for _, item := range p.TransformTools(ctx, "mainagent", nil) {
		if item.Name() == "source_search" {
			search = item
		}
	}
	for i := 0; i < 42; i++ {
		result, err := search.Call(ctx, json.RawMessage(fmt.Sprintf(`{"query":"sink-%d"}`, i)), nil)
		if err != nil || result.IsError {
			t.Fatal(result, err)
		}
	}
	if _, err := p.ChatContinuation(ctx); err != nil {
		t.Fatal("real evidence was mistaken for a stall", err)
	}
	turn, err := p.ChatTurn(ctx)
	if err != nil || turn.Tools != nil || !strings.Contains(turn.Instruction, "PROFILE") {
		t.Fatal(turn, err)
	}
	// The model can request further evidence, rather than being forced to
	// fabricate a completed checkpoint. Repeated source requests are not new.
	_, _ = p.workflowTool().Call(ctx, json.RawMessage(`{"action":"continue","summary":"需要阅读具体入口文件及授权调用链后再形成阶段结论"}`), nil)
	for i := 0; i < 2; i++ {
		_, _ = search.Call(ctx, json.RawMessage(`{"query":"sink-0"}`), nil)
		if _, err := p.ChatContinuation(ctx); err != nil {
			t.Fatal("stopped too early", err)
		}
	}
	if _, err := p.ChatContinuation(ctx); err == nil {
		t.Fatal("duplicate reads bypassed stall guard")
	}
}

func TestPhaseBatchRemindsWithoutBlockingFurtherEvidence(t *testing.T) {
	ctx := context.Background()
	p := &StaticPolicy{store: &workflowFixture{}}
	_ = p.BeginChat(ctx)
	_, _ = p.workflowTool().Call(ctx, json.RawMessage(`{"action":"start"}`), nil)
	var search tool.CoreTool
	for _, item := range p.TransformTools(ctx, "mainagent", nil) {
		if item.Name() == "source_search" {
			search = item
		}
	}
	for i := 0; i < auditPhaseBatch; i++ {
		_, _ = search.Call(ctx, json.RawMessage(fmt.Sprintf(`{"query":"sink-%d"}`, i)), nil)
	}
	turn, err := p.ChatTurn(ctx)
	if err != nil || turn.Tools != nil || !strings.Contains(turn.Instruction, "及时保存阶段结论") {
		t.Fatal("missing reminder or blocked evidence tools", turn, err)
	}
	result, _ := search.Call(ctx, json.RawMessage(`{"query":"more"}`), nil)
	if result.IsError {
		t.Fatal("phase reminder blocked legitimate source search", result)
	}
	_, _ = p.workflowTool().Call(ctx, json.RawMessage(`{"action":"continue","summary":"尚缺控制器到服务层的身份传递证据，需要读取对应实现"}`), nil)
	turn, _ = p.ChatTurn(ctx)
	if turn.Tools != nil {
		t.Fatal("continue did not restore tools")
	}
	result, _ = search.Call(ctx, json.RawMessage(`{"query":"more"}`), nil)
	if result.IsError {
		t.Fatal(result)
	}
	_, _ = p.workflowTool().Call(ctx, json.RawMessage(`{"action":"checkpoint","phase":"PROFILE","status":"reviewed","summary":"已检查主模块和入口源码；其他模块作为后续分类审计范围"}`), nil)
	turn, _ = p.ChatTurn(ctx)
	if turn.Tools != nil || !strings.Contains(turn.Instruction, "当前阶段：DATAFLOW") {
		t.Fatal(turn)
	}
}

type longWorkflowFixture struct{ workflowFixture }

func (*longWorkflowFixture) SourceFile(_ context.Context, _ airuntime.TaskExecution, path string) (app.SourceFile, error) {
	return app.SourceFile{Path: path, Text: true, SHA256: strings.Repeat("a", 64), Content: []byte(strings.Repeat("source line\n", 1100))}, nil
}

func TestSourceRead945To999SucceedsWhenCheckpointIsDue(t *testing.T) {
	ctx := context.Background()
	store := &longWorkflowFixture{}
	p := &StaticPolicy{store: store}
	_ = p.BeginChat(ctx)
	_, _ = p.workflowTool().Call(ctx, json.RawMessage(`{"action":"start"}`), nil)
	p.workflow.phaseCalls = auditPhaseBatch
	turn, err := p.ChatTurn(ctx)
	if err != nil || turn.Tools != nil {
		t.Fatal("checkpoint reminder hid source_read", turn, err)
	}
	var read tool.CoreTool
	for _, item := range p.TransformTools(ctx, "mainagent", nil) {
		if item.Name() == "source_read" {
			read = item
		}
	}
	input := json.RawMessage(`{"endLine":999,"path":"saas-manos-sunwoda-develop-energy_analysis/saas-manos-sunwoda-rest/src/main/java/com/igen/sunwoda/controller/PaasDeviceResource.java","startLine":945}`)
	result, err := read.Call(ctx, input, nil)
	var page app.SourcePage
	if err != nil || result.IsError || json.Unmarshal([]byte(result.Flatten()), &page) != nil {
		t.Fatal("valid source range was blocked", result.Flatten(), err)
	}
	if page.StartLine != 945 || page.EndLine != 999 || !store.read {
		t.Fatalf("range or receipt lost: %+v", page)
	}
	// A premature model stop must also leave evidence tools usable, without
	// requiring continue/checkpoint to unlock a valid source range.
	if _, err := p.ChatContinuation(ctx); err != nil {
		t.Fatal(err)
	}
	result, err = read.Call(ctx, input, nil)
	if err != nil || result.IsError {
		t.Fatal("continuation reminder blocked read", result.Flatten(), err)
	}
}
