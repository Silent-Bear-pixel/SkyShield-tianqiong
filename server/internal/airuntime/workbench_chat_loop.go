package airuntime

import (
	"context"
	"fmt"
	"iter"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

type workbenchChatProvider struct {
	llm.Provider
	calls atomic.Int64
	turns WorkbenchChatTurnPolicy
}

func (p *workbenchChatProvider) RuntimeModelOptions() RuntimeModelOptions {
	return ModelOptions(p.Provider)
}
func (p *workbenchChatProvider) ContextWindowTokens() int {
	return ModelOptions(p.Provider).ContextWindow
}
func (p *workbenchChatProvider) Stream(ctx context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		prepared, err := p.prepare(ctx, request)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		p.calls.Add(1)
		for event, err := range p.Provider.Stream(ctx, prepared) {
			if !yield(event, err) {
				return
			}
		}
	}
}
func (p *workbenchChatProvider) Complete(ctx context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	prepared, err := p.prepare(ctx, request)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	p.calls.Add(1)
	return p.Provider.Complete(ctx, prepared)
}

func (p *workbenchChatProvider) prepare(ctx context.Context, request llm.CompletionRequest) (llm.CompletionRequest, error) {
	// Compaction and other tool-free internal calls are not audit turns.
	if p.turns == nil || len(request.Tools) == 0 {
		return request, nil
	}
	turn, err := p.turns.ChatTurn(ctx)
	if err != nil {
		return request, err
	}
	if turn.Instruction != "" {
		request.System = append(append([]string(nil), request.System...), turn.Instruction)
	}
	if turn.Tools != nil {
		allowed := make(map[string]bool, len(turn.Tools))
		for _, name := range turn.Tools {
			allowed[name] = true
		}
		filtered := make([]llm.ToolSchema, 0, len(request.Tools))
		for _, schema := range request.Tools {
			if allowed[schema.Name] || schema.Name == tool.ReadToolOutputName {
				filtered = append(filtered, schema)
			}
		}
		request.Tools = filtered
	}
	return request, nil
}

// Each continuation shares the same request cancellation, execution lease,
// deadline, transcript and total turn budget. It never impersonates a new user
// message or acquires a new run after stop/deletion.
func runWorkbenchChat(ctx context.Context, controller WorkbenchChatController, message string, maxTurns int, calls func() int, run func(string, int) (string, error), progress func(string)) (string, error) {
	emptyReplies := 0
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		remaining := maxTurns
		if maxTurns > 0 {
			remaining -= calls()
			if remaining <= 0 {
				return "", fmt.Errorf("审计达到本轮轮数上限，阶段和证据已保存，审计尚未完成")
			}
		}
		reply, err := run(message, remaining)
		if err != nil {
			return "", err
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if deadline := agent.RunDeadline(ctx); !deadline.IsZero() && !time.Now().Before(deadline) {
			// The just-finished session has already run its timeout settlement.
			// Do not start another workflow continuation during the grace period.
			return reply, nil
		}
		if controller == nil {
			return reply, nil
		}
		next, err := controller.ChatContinuation(ctx)
		if err != nil {
			return "", err
		}
		if next == "" {
			if result, ok := controller.(WorkbenchChatResult); ok {
				saved, err := result.ChatResult(ctx)
				if err != nil {
					return "", err
				}
				if saved != "" {
					return saved, nil
				}
			}
			if strings.TrimSpace(reply) == "" {
				emptyReplies++
				if emptyReplies >= 3 {
					return "", fmt.Errorf("模型连续返回空答复，已保存现有审计记录")
				}
				message = "请根据已有证据直接回答用户的问题，不能只返回内部思考。"
				continue
			}
			return reply, nil
		}
		if progress != nil {
			progress("审计阶段尚未全部完成，正在自动继续。")
		}
		message = next
	}
}
