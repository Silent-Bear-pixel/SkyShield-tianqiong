package airuntime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type continuationFixture struct {
	pending int
	checks  int
}

func TestWorkbenchContinuationStopsAfterTimeoutSettlement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := withAgentRunDeadline(t.Context(), time.Now().Add(time.Minute))
		defer cancel()
		workflow := &continuationFixture{pending: 9}
		calls := 0
		reply, err := runWorkbenchChat(ctx, workflow, "scan", 0, func() int { return calls }, func(string, int) (string, error) {
			calls++
			time.Sleep(40 * time.Second)
			return "已保存阶段结果；预算到期，扫描未全部完成。", nil
		}, nil)
		if err != nil || reply == "" || calls != 2 || workflow.checks != 1 || ctx.Err() != nil {
			t.Fatalf("continued after settlement or lost reply: calls=%d checks=%d reply=%q err=%v", calls, workflow.checks, reply, err)
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Fatal("soft exploration deadline killed checkpointing", context.Cause(ctx))
		}
		cancel()
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatal("manual cancellation stopped propagating")
		}
	})
}

func (*continuationFixture) BeginChat(context.Context) error { return nil }
func (f *continuationFixture) ChatContinuation(context.Context) (string, error) {
	f.checks++
	if f.pending > 0 {
		return "continue remaining audit", nil
	}
	return "", nil
}

func TestAuditContinuationDoesNotWaitForAnotherUserMessage(t *testing.T) {
	f := &continuationFixture{pending: 3}
	calls := 0
	reply, err := runWorkbenchChat(context.Background(), f, "审计整个项目", 10, func() int { return calls }, func(message string, remaining int) (string, error) {
		calls++
		if remaining != 11-calls {
			t.Fatal("turn budget reset")
		}
		f.pending--
		if calls > 1 && message != "continue remaining audit" {
			t.Fatal(message)
		}
		if f.pending > 0 {
			return "是否继续审计下一个模块？", nil
		}
		return "审计报告", nil
	}, nil)
	if err != nil || reply != "审计报告" || calls != 3 {
		t.Fatalf("%q %v calls=%d", reply, err, calls)
	}
}

func TestAuditContinuationHonorsTotalBudgetAndCancellation(t *testing.T) {
	f := &continuationFixture{pending: 9}
	calls := 0
	_, err := runWorkbenchChat(context.Background(), f, "audit", 2, func() int { return calls }, func(string, int) (string, error) { calls++; return "continue?", nil }, nil)
	if err == nil || !strings.Contains(err.Error(), "轮数上限") || calls != 2 {
		t.Fatalf("calls=%d %v", calls, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls = 0
	_, err = runWorkbenchChat(ctx, f, "audit", 0, func() int { return calls }, func(string, int) (string, error) { calls++; cancel(); return "continue?", nil }, nil)
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("ran after stop: %d %v", calls, err)
	}
}

func TestCodeAuditCatalogIsIndependentAndTemplateRenders(t *testing.T) {
	a, ok := BuiltinChatAgent(CodeAuditAgentKey)
	if !ok || !a.Builtin || a.Role != "assistant" || a.SettingsKey == "assistant" || a.Options.InteractiveShell || a.Options.WebSearch {
		t.Fatalf("%+v", a)
	}
	if ValidateAgentPromptTemplate(a.Key, a.PromptTemplate) != nil || !strings.Contains(a.PromptTemplate, "audit_workflow") {
		t.Fatal("invalid audit prompt")
	}
	m, _ := BuiltinChatAgent("mainagent")
	if m.PromptTemplate == a.PromptTemplate {
		t.Fatal("audit inherited human interface prompt")
	}
}

type turnGuidanceFixture struct {
	err   error
	calls int
}

func (f *turnGuidanceFixture) ChatTurn(context.Context) (WorkbenchChatTurn, error) {
	f.calls++
	return WorkbenchChatTurn{Instruction: "current phase PROFILE", Tools: []string{"audit_workflow"}}, f.err
}

func TestAuditTurnGuidanceKeepsToolDefinitionsAndCachedSystemImmutable(t *testing.T) {
	f := &turnGuidanceFixture{}
	p := &workbenchChatProvider{turns: f}
	req := llm.CompletionRequest{System: []string{"original"}, Tools: []llm.ToolSchema{{Name: "source_read"}, {Name: "audit_workflow"}, {Name: "ReadToolOutput"}}}
	prepared, err := p.prepare(context.Background(), req)
	if err != nil || len(prepared.Tools) != 2 || prepared.Tools[0].Name != "audit_workflow" || prepared.Tools[1].Name != "ReadToolOutput" || len(prepared.System) != 2 {
		t.Fatal(prepared, err)
	}
	if len(req.Tools) != 3 || req.Tools[0].Name != "source_read" || len(req.System) != 1 {
		t.Fatal("changed cached request", req)
	}
	_, _ = p.prepare(context.Background(), llm.CompletionRequest{System: []string{"summarize"}})
	if f.calls != 1 {
		t.Fatal("injected audit work into internal compaction")
	}
	f.err = context.Canceled
	if _, err := p.prepare(context.Background(), req); !errors.Is(err, context.Canceled) {
		t.Fatal("lost stop/lease error", err)
	}
}

type completedReportFixture struct{ continuationFixture }

func (*completedReportFixture) ChatResult(context.Context) (string, error) {
	return "# 已保存的审计报告\n证据和覆盖缺口", nil
}

func TestAuditCompletionReturnsSavedReportEvenWhenLastModelTurnIsEmpty(t *testing.T) {
	f := &completedReportFixture{}
	calls := 0
	reply, err := runWorkbenchChat(context.Background(), f, "audit", 5, func() int { return calls }, func(string, int) (string, error) { calls++; return "", nil }, nil)
	if err != nil || !strings.Contains(reply, "已保存的审计报告") || calls != 1 {
		t.Fatal(reply, err, calls)
	}
}

func TestQuestionModeEmptyRepliesAreBounded(t *testing.T) {
	f := &continuationFixture{}
	calls := 0
	_, err := runWorkbenchChat(context.Background(), f, "explain", 0, func() int { return calls }, func(string, int) (string, error) { calls++; return "", nil }, nil)
	if err == nil || calls != 3 {
		t.Fatal(err, calls)
	}
}
