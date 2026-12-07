package airuntime

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

type longAuditProvider struct{ calls int }

func (p *longAuditProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		time.Sleep(90 * time.Second)
		if ctx.Err() != nil {
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "Audit complete."}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}}
		if p.calls <= 85 {
			events = []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: fmt.Sprint(p.calls), ToolName: "read_evidence"}, {Type: llm.SEToolInputJSON, Text: "{}"}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}, {Type: llm.SEMessageStop}}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p *longAuditProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for event, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(event)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestAgentDefaultsRunPastFormerTurnsAndTimeLimits(t *testing.T) {
	for _, definition := range BuiltinChatAgents() {
		if definition.MaxTurns != 0 || definition.RunSeconds != 0 || agent.WrapupTurnsDefault(definition.Key) != 0 {
			t.Fatalf("implicit budget for %s", definition.Key)
		}
	}
	for _, key := range []string{CodeAuditAgentKey, IntranetAgentKey, "pentest", "info_gatherer", "custom_fixture"} {
		for _, syncMode := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", key, syncMode), func(t *testing.T) {
				runner, err := NewChatRunner(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				synctest.Test(t, func(t *testing.T) {
					provider := &longAuditProvider{}
					config := DefaultAgentConfig(key)
					reads := 0
					probe := tool.Build(tool.Spec{Name: "read_evidence", Schema: map[string]any{"type": "object"}, Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
						reads++
						return tool.Text("evidence"), nil
					}})
					run := reliabilityChatRun(provider)
					run.AgentKey, run.NonStreaming, run.Tools = key, syncMode, []tool.CoreTool{probe}
					run.MaxTurns, run.MaxDuration = config.MaxTurns, time.Duration(config.RunSeconds)*time.Second
					started := time.Now()
					reply, err := runner.Run(t.Context(), run, nil)
					if err != nil || reply != "Audit complete." || reads != 85 || time.Since(started) < 2*time.Hour {
						t.Fatalf("implicit stop: err=%v reads=%d elapsed=%s reply=%q", err, reads, time.Since(started), reply)
					}
				})
			})
		}
	}
}
