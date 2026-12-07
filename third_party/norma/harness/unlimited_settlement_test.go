package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// Exercise both model transports with enough real tool turns and elapsed fake
// time to cross the former 2/10-turn and 30-second checkpoint limits.
func TestSettlementCanFinishSlowModelAndManyCheckpoints(t *testing.T) {
	for _, syncMode := range []bool{false, true} {
		t.Run(fmt.Sprint(syncMode), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls, saved := 0, 0
				save := tool.Build(tool.Spec{Name: "save", Schema: map[string]any{"type": "object"}, Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
					saved++
					return tool.Text("saved"), nil
				}})
				call := func(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						calls++
						if calls > 1 {
							if !llm.IsBudgetSettlement(ctx) {
								t.Error("missing settlement context")
							}
							time.Sleep(45 * time.Second)
							if err := ctx.Err(); err != nil {
								yield(llm.StreamEvent{}, err)
								return
							}
						}
						events := textTurn("All checkpoints saved; report complete.")
						if calls <= 13 {
							events = toolTurn(fmt.Sprint(calls), "save", "{}")
						}
						for _, event := range events {
							if !yield(event, nil) {
								return
							}
						}
					}
				}
				deps := QueryDeps{CallModel: call, CallModelSync: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
					acc := llm.NewAccumulator()
					for event, err := range call(ctx, req) {
						if err != nil {
							return llm.Message{}, "", llm.Usage{}, err
						}
						acc.Add(event)
					}
					return acc.Message(), acc.StopReason, acc.Usage, nil
				}}
				term := drain(t, QueryInput{NonStreaming: syncMode, Tools: tool.NewRegistry(save), PermissionMode: permission.ModeBypass,
					MaxTurns: 1, Settlement: &Settlement{Prompt: "Save all checkpoints and report."}}, deps)
				if term.Reason != ReasonMaxTurns || term.Err != nil || term.Text == "" || saved != 13 || calls != 14 {
					t.Fatalf("checkpoint interrupted: reason=%s err=%v saved=%d calls=%d", term.Reason, term.Err, saved, calls)
				}
			})
		})
	}
}

func TestUnlimitedSettlementStillHonorsManualCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		calls := 0
		term := drainWithCtx(t, ctx, QueryInput{Settlement: &Settlement{Prompt: "Save results"}}, QueryDeps{CallModel: func(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				calls++
				if calls == 1 {
					yield(llm.StreamEvent{}, llm.ErrRunBudget)
					return
				}
				time.AfterFunc(45*time.Second, stop)
				<-ctx.Done()
				yield(llm.StreamEvent{}, ctx.Err())
			}
		}})
		if term.Reason != ReasonAbortedStreaming || calls != 2 {
			t.Fatalf("manual stop ignored: reason=%s calls=%d", term.Reason, calls)
		}
	})
}
