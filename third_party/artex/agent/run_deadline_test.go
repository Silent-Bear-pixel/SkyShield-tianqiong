package agent

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

func TestMainAgentSharedDeadlineSettlesSilentModel(t *testing.T) {
	for _, nonStreaming := range []bool{false, true} {
		t.Run(map[bool]string{false: "stream", true: "complete"}[nonStreaming], func(t *testing.T) {
			work := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				provider := captureUsageProvider{stream: func(ctx context.Context, yield func(llm.StreamEvent, error) bool) {
					calls++
					if calls == 1 {
						<-ctx.Done()
						yield(llm.StreamEvent{}, ctx.Err())
						return
					}
					for _, event := range []llm.StreamEvent{{Type: llm.SETextDelta, Text: "已保存部分结果，剩余扫描尚未完成。"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}} {
						if !yield(event, nil) {
							return
						}
					}
				}}
				ctx, cancel := context.WithTimeoutCause(t.Context(), 40*time.Second, AbortRunHardTimeout)
				defer cancel()
				ctx = WithRunDeadline(ctx, time.Now().Add(10*time.Second))
				ctx = WithHostPolicy(ctx, HostPolicy{AllowWebFetch: false, TransformTools: func(context.Context, string, []tool.CoreTool) []tool.CoreTool { return []tool.CoreTool{} }})
				main := NewMainAgent(provider, "fixture", work, nil, 100000, 0)
				main.SetManagedCompletion(true)
				main.SetNonStreaming(func() bool { return nonStreaming })
				var terminal string
				started := time.Now()
				reply, err := main.Chat(ctx, 17, 0, nil, (&db.DB{}).Exploration(17), "fixture", "continue", func(a db.Activity) {
					if a.Kind == "result" {
						terminal = a.TerminalReason
					}
				}, nil, nil, nil, nil)
				if err != nil || terminal != "timeout" || reply != "已保存部分结果，剩余扫描尚未完成。" || calls != 2 || ctx.Err() != nil || time.Since(started) != 10*time.Second {
					t.Fatalf("did not settle before hard cancellation: reply=%q err=%v reason=%s calls=%d elapsed=%s", reply, err, terminal, calls, time.Since(started))
				}
			})
		})
	}
}

func TestSharedDeadlineCannotBeExtendedByContinuation(t *testing.T) {
	deadline := time.Now().Add(time.Minute)
	ctx := WithRunDeadline(t.Context(), deadline)
	for _, next := range []time.Time{deadline.Add(time.Hour), {}} {
		if got := RunDeadline(WithRunDeadline(ctx, next)); !got.Equal(deadline) {
			t.Fatal("continuation extended the shared deadline", got)
		}
	}
}
