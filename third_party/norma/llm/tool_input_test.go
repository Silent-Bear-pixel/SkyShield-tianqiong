package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMalformedArgumentsSurviveTranscriptButNotProviderMetadata(t *testing.T) {
	for _, raw := range []string{` {"offset":0x100} `, `{"query":"\x41"}`, `{"offset":`, "```json\n{}\n```"} {
		acc := NewAccumulator()
		acc.Add(StreamEvent{Type: SEToolUseStart, ToolID: "bad", ToolName: "probe"})
		// Exercise fragmented input, including splits within a numeric literal.
		for _, r := range raw {
			acc.Add(StreamEvent{Type: SEToolInputJSON, Text: string(r)})
		}
		message := acc.Message()
		block := message.ToolUses()[0]
		if string(block.Input) != `{}` || block.InvalidInput != raw || string(block.ToolInput()) != raw {
			t.Fatalf("malformed arguments were lost: %+v", block)
		}
		data, err := json.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		var loaded Message
		if err := json.Unmarshal(data, &loaded); err != nil {
			t.Fatal(err)
		}
		if string(loaded.ToolUses()[0].ToolInput()) != raw {
			t.Fatal("transcript round trip changed raw arguments")
		}
		req := CompletionRequest{Messages: []Message{loaded, {Role: RoleUser, Content: []ContentBlock{ToolResultText("bad", "invalid tool input; not executed", true)}}}}
		body, err := (&anthropicProvider{}).buildBody(req, false)
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(body) || strings.Contains(string(body), "invalid_input") {
			t.Fatalf("host metadata leaked onto provider wire: %s", body)
		}
		var wire struct {
			Messages []Message `json:"messages"`
		}
		if err := json.Unmarshal(body, &wire); err != nil {
			t.Fatal(err)
		}
		if string(wire.Messages[0].ToolUses()[0].Input) != `{}` {
			t.Fatal("provider tool input must remain valid JSON")
		}
		if req.Messages[0].ToolUses()[0].InvalidInput != raw {
			t.Fatal("provider projection modified host history")
		}
	}
}

func TestValidToolArgumentsRemainExact(t *testing.T) {
	for _, raw := range []string{` {"address":"0x23000000"} `, `{"offset":256}`, `{"large":9007199254740993}`, `null`, `[]`} {
		b := (ContentBlock{Type: BlockToolUse, Input: []byte(raw)}).NormalizeToolInput()
		if b.InvalidInput != "" || string(b.Input) != raw || string(b.ToolInput()) != raw {
			t.Fatalf("valid JSON changed: %+v", b)
		}
	}
}
