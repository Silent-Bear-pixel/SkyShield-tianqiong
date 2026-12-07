package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

type roundOutputKey struct{}

// Tools still start while the model streams. Only result presentation waits for
// the completed response, when its input usage, tool count and output size are
// known. Each batch owns its budget; cancelled/orphaned tools cannot spend the
// next batch's allowance. All content blocks and parallel calls share it.
type roundOutputBudget struct {
	ready     chan struct{}
	once      sync.Once
	mu        sync.Mutex
	enabled   bool
	remaining int
	calls     int
	loop      *loop
}

func newRoundOutputBudget(l *loop) *roundOutputBudget {
	return &roundOutputBudget{ready: make(chan struct{}), loop: l, enabled: l.in.ToolResultBudget != nil}
}

// Conservative fallback for providers without input accounting, including
// schemas, Unicode and nested results. It must not override measured usage:
// bytes/2 substantially overestimates long source/binary-analysis sessions.
func resultRequestTokens(req llm.CompletionRequest) int {
	n := 0
	for _, s := range req.System {
		n += len(s)
	}
	for _, msg := range req.Messages {
		n += 32 + resultBlockBytes(msg.Content)
	}
	for _, schema := range req.Tools {
		b, _ := json.Marshal(schema)
		n += len(b)
	}
	return (n + 1) / 2
}

func resultBlockBytes(blocks []llm.ContentBlock) int {
	n := 0
	for _, b := range blocks {
		n += 16 + len(b.Text) + len(b.Thinking) + len(b.Name) + len(b.Input) + resultBlockBytes(b.Content)
	}
	return n
}

func (b *roundOutputBudget) prepare(req llm.CompletionRequest, asst llm.Message, usage llm.Usage) {
	b.once.Do(func() {
		defer close(b.ready)
		b.calls = max(1, len(asst.ToolUses()))
		if !b.enabled {
			return
		}
		window, reply := b.loop.in.ToolResultBudget()
		input := usage.InputTokens // Canonical usage already includes cache reads/writes.
		if input <= 0 {
			input = resultRequestTokens(req)
		}
		used := input + max(usage.OutputTokens, (resultBlockBytes(asst.Content)+1)/2)
		// Reserve at least one compact reference per call even if no result data
		// fits. The next request's normal compactor can then free space for pages.
		guard := max(1024, window/20) + b.calls*512
		b.remaining = max(0, window-used-max(reply, 0)-guard) * 2
	})
}

func (b *roundOutputBudget) capture(ctx context.Context, tc *tool.ToolContext, name string, res tool.Result) tool.Result {
	select {
	case <-b.ready:
	case <-ctx.Done():
		return b.preserveInterrupted(tc, name, res)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ctx.Err() != nil {
		return b.preserveInterrupted(tc, name, res)
	}
	// Tool-injected messages remain intact, but consume the same allowance.
	for _, msg := range res.Extra {
		b.remaining = max(0, b.remaining-resultBlockBytes(msg.Content))
	}
	budget := 1024 + b.remaining/max(1, b.calls)
	if tc.MaxOutputChars > 0 {
		budget = min(budget, tc.MaxOutputChars)
	}
	b.calls = max(0, b.calls-1)
	var out tool.Result
	if res.OutputPage != nil && b.loop.outputs != nil {
		page, err := b.loop.outputs.Read(*res.OutputPage, budget)
		if err != nil {
			out = tool.Errorf("Cannot read tool output page: " + err.Error())
		} else {
			out = tool.Text(page)
			out.IsError = res.IsError
		}
		out.Extra = res.Extra
	} else {
		out = b.captureResult(tc, name, res, budget)
	}
	b.remaining = max(0, b.remaining-max(0, resultBlockBytes(out.Content)-1024))
	return out
}

// A completed tool must not lose its evidence just because the model stream
// stalls or is cancelled before the round's result budget is available.
func (b *roundOutputBudget) preserveInterrupted(tc *tool.ToolContext, name string, res tool.Result) tool.Result {
	id := ""
	if res.OutputPage != nil {
		id = res.OutputPage.OutputID
	} else if b.loop.outputs != nil && len(res.Content) > 0 {
		raw := res.Flatten()
		if len(res.Content) > 1 {
			data, err := json.Marshal(res.Content)
			if err == nil {
				raw = string(data)
			}
		}
		if raw != "" {
			var err error
			id, err = b.loop.outputs.Save(raw, name, tc.ToolUseID)
			if err != nil {
				return tool.Errorf("Tool returned, but presentation was interrupted and its output could not be saved. Verify existing evidence before retrying.")
			}
		}
	}
	if id != "" {
		return tool.Errorf("Tool returned before cancellation; unread output is saved as " + id + ". ReadToolOutput can recover it; do not rerun the source tool just to recover output.")
	}
	return tool.Errorf("Tool result presentation interrupted; execution effects may already exist. Verify before retrying.")
}

func (b *roundOutputBudget) captureResult(tc *tool.ToolContext, name string, res tool.Result, budget int) tool.Result {
	if resultBlockBytes(res.Content) <= budget {
		return res
	}
	texts := []string{}
	for _, block := range res.Content {
		if block.Type == llm.BlockText {
			texts = append(texts, block.Text)
		}
	}
	if len(texts) == 0 {
		return res
	}
	raw := texts[0]
	if len(texts) > 1 {
		data, _ := json.Marshal(map[string]any{"textBlocks": texts})
		raw = string(data)
	}
	var view string
	var err error
	if b.loop.outputs != nil {
		view, err = b.loop.outputs.Capture(raw, name, tc.ToolUseID, budget)
	} else {
		err = fmt.Errorf("no output directory configured")
	}
	if err != nil {
		// Never silently claim full evidence was saved or analyzed on I/O failure.
		fields := map[string]any{"kind": "tool_output_unavailable", "sourceTool": boundedResultText(name, 64),
			"originalBytes": len(raw), "unreadBytes": len(raw), "analysis": "incomplete",
			"error": "Cannot preserve/read complete tool output: " + boundedResultText(err.Error(), 160)}
		for previewBytes := budget / 4; ; previewBytes /= 2 {
			if previewBytes > 0 {
				fields["preview"] = tool.Capture(&tool.ToolContext{MaxOutputChars: previewBytes}, raw)
			} else {
				delete(fields, "preview")
			}
			payload, _ := json.Marshal(fields)
			if len(payload) <= budget || previewBytes == 0 {
				view = string(payload)
				if len(view) > budget {
					view = boundedResultText("Tool output unavailable; context allowance cannot hold its metadata. Full analysis is incomplete.", budget)
				}
				break
			}
		}
		res.IsError = true
	}
	content := make([]llm.ContentBlock, 0, len(res.Content))
	inserted := false
	for _, block := range res.Content {
		if block.Type != llm.BlockText {
			content = append(content, block)
		} else if !inserted {
			content = append(content, llm.TextBlock(view))
			inserted = true
		}
	}
	res.Content = content
	return res
}

func boundedResultText(value string, bytes int) string {
	return strings.ToValidUTF8(value[:min(len(value), max(0, bytes))], "")
}
