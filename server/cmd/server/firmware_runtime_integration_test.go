package main

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/firmware/infrastructure"
)

type firmwareFixtureProvider struct {
	index      int
	evidence   string
	toolErrors []string
}

func (p *firmwareFixtureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	index := p.index
	if len(req.Messages) > 0 {
		for _, block := range req.Messages[len(req.Messages)-1].Content {
			if block.IsError {
				raw, _ := json.Marshal(block.Content)
				p.toolErrors = append(p.toolErrors, string(raw))
			}
		}
	}
	p.index++
	return func(yield func(llm.StreamEvent, error) bool) {
		if !strings.Contains(strings.Join(req.System, "\n"), agent.CredentialEvidenceInstructions) {
			yield(llm.StreamEvent{}, fmt.Errorf("firmware conversation missing current credential presentation policy"))
			return
		}
		for _, item := range req.Tools {
			switch item.Name {
			case "Bash", "Read", "WebFetch", "network_scan", "audit_workflow", "intranet_workflow", "execute_extra_tool":
				yield(llm.StreamEvent{}, fmt.Errorf("firmware exposed unrelated tool %s", item.Name))
				return
			}
		}
		if !strings.Contains(strings.Join(req.System, "\n"), "firmware_workflow") {
			yield(llm.StreamEvent{}, fmt.Errorf("firmware prompt missing"))
			return
		}
		name := ""
		var input any
		switch {
		case index == 0:
			name, input = "firmware_workflow", map[string]any{"action": "start"}
		case index == 1:
			// A premature model answer must be resumed by the controller.
		case index >= 2 && index < 2+len(app.Baseline):
			name, input = "firmware_check", app.CheckResult{CheckID: app.Baseline[index-2].ID, Status: "unknown", Reason: "fixture 无此项材料；静态范围未证明安全", EvidenceIDs: []string{p.evidence}}
		case index == 2+len(app.Baseline):
			// A saved old report or a full check matrix cannot bypass the current
			// revision's final coverage review.
			name, input = "firmware_report", map[string]any{}
		case index == 3+len(app.Baseline):
			name, input = "firmware_coverage", app.CoverageUpdate{Action: "finalize", Summary: "fixture 复核所有已处置候选及输入面", Limitations: "仅 fixture，受阻路径保留在部分覆盖报告", EvidenceIDs: []string{p.evidence}}
		case index == 4+len(app.Baseline):
			name, input = "firmware_report", map[string]any{}
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		stop := "end_turn"
		if name != "" {
			raw, _ := json.Marshal(input)
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("firmware-%d", index), ToolName: name}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(raw)}, nil) {
				return
			}
			stop = "tool_use"
		} else if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "是否继续下个模块？"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}
func (p *firmwareFixtureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	a := llm.NewAccumulator()
	for event, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		a.Add(event)
	}
	return a.Message(), a.StopReason, a.Usage, nil
}

func verifyFirmwareConversation(t *testing.T, f *app.Facade, tasks *airepo.TaskStore, connector *airuntime.TaskGraphConnector, execution airuntime.TaskExecution, evidence string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	runner := airuntime.NewTaskRunner(connector, t.TempDir(), func(int) []tool.CoreTool { t.Error("firmware requested host tools"); return nil }, nil)
	runner.SetWorkbenchResolver(infra.Resolver(f))
	runner.SetTaskBudgetResolver(func(context.Context, int) (airuntime.ModelRunBudgetLimits, error) {
		t.Error("firmware inherited a shared task request/token budget")
		return airuntime.ModelRunBudgetLimits{Requests: 1, Tokens: 1}, nil
	})
	runner.SetNativeTools(true, func(context.Context, int, string, []tool.CoreTool) ([]tool.CoreTool, error) {
		t.Error("firmware requested generic MCP tools")
		return nil, nil
	})
	provider := &firmwareFixtureProvider{evidence: evidence}
	runner.SetAgentResolver(func(_ context.Context, _ int, key string) (airuntime.ChatAgentDefinition, error) {
		if key != airuntime.FirmwareAgentKey {
			t.Errorf("wrong Agent %s", key)
		}
		definition, _ := airuntime.BuiltinChatAgent(key)
		definition.RuntimeConfigured = true
		definition.MaxTurns, definition.RunSeconds = 1, 1
		return definition, nil
	})
	runner.SetRoleProviderResolver(func(_ context.Context, _ int, key string) (llm.Provider, string, bool, error) {
		if key != airuntime.FirmwareAgentKey {
			t.Errorf("wrong model role %s", key)
		}
		return provider, "fixture", true, nil
	})
	reply, err := runner.ChatIndependent(ctx, execution, provider, "fixture", "继续完成固件静态分析")
	if err != nil || !strings.Contains(reply, "查看完整报告与下载") || strings.Contains(reply, "## 6. 其他情况说明") || provider.index < len(app.Baseline)+3 {
		t.Fatalf("firmware workflow incomplete: calls=%d, error=%v, reply=%q, tool errors=%v", provider.index, err, reply, provider.toolErrors)
	}
	trace, err := tasks.ListMainTranscript(ctx, execution.UserID, execution.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range trace {
		if item.Kind == "assistant_message" && item.Summary == reply {
			return
		}
	}
	t.Fatal("final persisted firmware summary not visible in shared chat")
}
