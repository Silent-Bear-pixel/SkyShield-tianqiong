package llm

import (
	"encoding/json"
	"strings"
)

// NormalizeToolInput makes model arguments serializable without repairing or
// discarding malformed bytes. Both streaming dispatch and message assembly use
// this representation, as does non-streaming dispatch before journaling.
func (b ContentBlock) NormalizeToolInput() ContentBlock {
	if b.Type != BlockToolUse {
		return b
	}
	if b.InvalidInput != "" {
		b.Input = json.RawMessage(`{}`)
	} else if strings.TrimSpace(string(b.Input)) == "" {
		b.Input = json.RawMessage(`{}`)
	} else if !json.Valid(b.Input) {
		b.InvalidInput = string(b.Input)
		b.Input = json.RawMessage(`{}`)
	}
	return b
}

// ToolInput returns the actual model arguments for validation, permission
// checks, execution and host diagnostics, never a serialization placeholder.
func (b ContentBlock) ToolInput() json.RawMessage {
	if b.InvalidInput != "" {
		return json.RawMessage(b.InvalidInput)
	}
	return b.Input
}

// providerMessages removes transcript-only diagnostics from the Anthropic
// content-block wire format without changing the host's persisted history.
// Error tool results explain rejected calls to the model.
func providerMessages(messages []Message) []Message {
	out := make([]Message, len(messages))
	for i, m := range messages {
		out[i] = Message{Role: m.Role, Content: providerBlocks(m.Content)}
	}
	return out
}

func providerBlocks(blocks []ContentBlock) []ContentBlock {
	out := make([]ContentBlock, len(blocks))
	for i, b := range blocks {
		b = b.NormalizeToolInput()
		b.InvalidInput = ""
		if b.Content != nil {
			b.Content = providerBlocks(b.Content)
		}
		out[i] = b
	}
	return out
}
