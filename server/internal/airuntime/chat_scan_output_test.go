package airuntime

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

type scanOutputProvider struct {
	calls  int
	result llm.ContentBlock
}

func (p *scanOutputProvider) Stream(_ context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		for _, message := range request.Messages {
			for _, block := range message.Content {
				if block.Type == llm.BlockToolResult && block.ToolUseID == "scan-1" {
					p.result = block
				}
			}
		}
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "已保存部分结果，扫描未全部完成。"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}}
		if p.calls == 1 {
			events = []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: "scan-1", ToolName: "scan_fixture"}, {Type: llm.SEToolInputJSON, Text: "{}"}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}, {Type: llm.SEMessageStop}}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p *scanOutputProvider) Complete(ctx context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for event, err := range p.Stream(ctx, request) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(event)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestAllChatAgentsReceiveAdaptiveScanResults(t *testing.T) {
	for _, key := range []string{"assistant", "pentest", "info_gatherer", "internal_pentest", "custom_fixture"} {
		for _, nonStreaming := range []bool{false, true} {
			for _, window := range []int{16000, 200000} {
				t.Run(fmt.Sprintf("%s/%t/%d", key, nonStreaming, window), func(t *testing.T) {
					root := t.TempDir()
					runner, err := NewChatRunner(root)
					if err != nil {
						t.Fatal(err)
					}
					provider := &scanOutputProvider{}
					raw := `{"targets":[` + strings.Repeat(`"192.168.100.100",`, 4095) + `"192.168.100.101"],"status":"partial","error":"scan timed out","observationCount":982}`
					probe := tool.Build(tool.Spec{Name: "scan_fixture", Schema: map[string]any{"type": "object"}, Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
						// Deliberately omit Capture: the common harness must protect all
						// tools, including third-party/custom tools with raw output.
						return tool.Errorf(raw), nil
					}})
					run := reliabilityChatRun(provider)
					run.AgentKey, run.NonStreaming, run.Tools = key, nonStreaming, []tool.CoreTool{probe}
					run.ContextWindow = window
					reply, err := runner.Run(t.Context(), run, nil)
					if err != nil {
						t.Fatal(err)
					}
					if provider.calls != 2 || !provider.result.IsError || len(provider.result.Content) != 1 {
						t.Fatalf("missing original error semantics: calls=%d result=%+v", provider.calls, provider.result)
					}
					got := provider.result.Content[0].Text
					if !json.Valid([]byte(got)) || !strings.Contains(got, `"status":"partial"`) || !strings.Contains(got, `"observationCount":982`) || !strings.Contains(got, "scan timed out") {
						t.Fatalf("model lost scan metadata (%d bytes)", len(got))
					}
					if window == 200000 {
						if got != raw || strings.Contains(reply, "尚未完整读取") {
							t.Fatal("large model window unnecessarily reduced complete evidence")
						}
						t.Logf("%s: all %d bytes fit the active context", key, len(got))
						return
					}
					var page tool.OutputPage
					if err := json.Unmarshal([]byte(got), &page); err != nil {
						t.Fatal(err)
					}
					if len(got) >= len(raw) || !page.HasMore || page.NextOffset == nil || page.Coverage.UnreadBytes <= 0 || page.Coverage.InputComplete || !strings.Contains(reply, "尚未完整读取") {
						t.Fatal("partial input or final answer concealed unread evidence", page.Coverage)
					}
					full, err := os.ReadFile(filepath.Join(root, run.TenantID, "user-7", "work", "sessions", run.SessionID, "cmd-output", page.OutputID+".txt"))
					if err != nil || string(full) != raw {
						t.Fatal("complete scan evidence missing", err)
					}
					t.Logf("%s: %d bytes, first page %d bytes, %d unread bytes retained", key, len(raw), len(page.Content), page.Coverage.UnreadBytes)
				})
			}
		}
	}
}

func TestChatAgentsSettleSlowScansWithinSharedBudget(t *testing.T) {
	for _, key := range []string{"pentest", "info_gatherer", "custom_fixture"} {
		t.Run(key, func(t *testing.T) {
			runner, err := NewChatRunner(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				provider := &scanOutputProvider{}
				probe := tool.Build(tool.Spec{Name: "scan_fixture", Schema: map[string]any{"type": "object"}, Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
					<-ctx.Done()
					return tool.Result{}, ctx.Err()
				}})
				run := reliabilityChatRun(provider)
				run.AgentKey, run.Tools, run.MaxDuration = key, []tool.CoreTool{probe}, 10*time.Second
				var reason string
				started := time.Now()
				reply, err := runner.Run(t.Context(), run, func(a Activity) {
					if a.Kind == "result" {
						reason = a.TerminalReason
					}
				})
				if err != nil || reason != "timeout" || provider.calls != 2 || reply != "已保存部分结果，扫描未全部完成。" || time.Since(started) != 10*time.Second {
					t.Fatalf("scan did not settle: reason=%s err=%v calls=%d reply=%q elapsed=%s", reason, err, provider.calls, reply, time.Since(started))
				}
			})
		})
	}
}

func TestChatPreparationExhaustionStillSettles(t *testing.T) {
	for _, stage := range []string{"tool_layer", "mcp_discovery"} {
		t.Run(stage, func(t *testing.T) {
			runner, err := NewChatRunner(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				provider := &stallThenSettleProvider{}
				run := reliabilityChatRun(provider)
				run.MaxDuration = 10 * time.Second
				if stage == "tool_layer" {
					run.ToolLayer = func(context.Context, int, string, []tool.CoreTool) ([]tool.CoreTool, error) {
						time.Sleep(20 * time.Second)
						return nil, nil
					}
				} else {
					run.MCPAugmenter = func(context.Context, string) ([]tool.CoreTool, agent.DeferredInfo, func()) {
						time.Sleep(20 * time.Second)
						return nil, agent.DeferredInfo{}, func() {}
					}
				}
				var reason string
				started := time.Now()
				reply, err := runner.Run(t.Context(), run, func(a Activity) {
					if a.Kind == "result" {
						reason = a.TerminalReason
					}
				})
				if err != nil || reason != "timeout" || reply == "" || time.Since(started) >= 21*time.Second {
					t.Fatalf("slow preparation skipped settlement: reply=%q err=%v reason=%s elapsed=%s", reply, err, reason, time.Since(started))
				}
			})
		})
	}
}
