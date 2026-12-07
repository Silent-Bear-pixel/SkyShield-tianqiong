package agentcore

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

type pagingTestProvider struct {
	call func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error]
}

func (p pagingTestProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return p.call(ctx, req)
}

func (p pagingTestProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for event, err := range p.call(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(event)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestAgentReadsAllOutputPagesWithoutReexecutingTool(t *testing.T) {
	for _, nonStreaming := range []bool{false, true} {
		t.Run(fmt.Sprint(nonStreaming), func(t *testing.T) {
			raw := `{"records":[` + strings.Repeat(`{"host":"192.168.2.10","evidence":"发现🙂"},`, 2000) + `{}],"status":"partial"}`
			collected, calls, scans := "", 0, 0
			provider := pagingTestProvider{call: func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				return func(yield func(llm.StreamEvent, error) bool) {
					calls++
					if calls > 100 {
						t.Fatal("page loop made no progress")
					}
					readerAvailable := false
					for _, schema := range req.Tools {
						readerAvailable = readerAvailable || schema.Name == tool.ReadToolOutputName
					}
					if !readerAvailable {
						t.Fatal("saved output is not readable with this Agent's tools")
					}
					name, input := "scan_fixture", `{}`
					var latest *llm.ContentBlock
					for _, msg := range req.Messages {
						for _, block := range msg.Content {
							if block.Type == llm.BlockToolResult {
								b := block
								latest = &b
							}
						}
					}
					if latest != nil {
						var page tool.OutputPage
						if len(latest.Content) != 1 || json.Unmarshal([]byte(latest.Content[0].Text), &page) != nil || page.Offset != int64(len(collected)) {
							t.Fatal("lost page continuity")
						}
						collected += page.Content
						if !page.HasMore {
							if !page.Coverage.InputComplete || collected != raw {
								t.Fatal("EOF before every byte was received")
							}
							for _, e := range []llm.StreamEvent{{Type: llm.SETextDelta, Text: "已读取完整结果。"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}} {
								if !yield(e, nil) {
									return
								}
							}
							return
						}
						if page.NextOffset == nil || *page.NextOffset <= page.Offset {
							t.Fatal("non-progressing cursor")
						}
						name = tool.ReadToolOutputName
						args, _ := json.Marshal(tool.OutputPageRequest{OutputID: page.OutputID, Offset: *page.NextOffset})
						input = string(args)
					}
					for _, e := range []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: fmt.Sprint(calls), ToolName: name}, {Type: llm.SEToolInputJSON, Text: input}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}, {Type: llm.SEMessageStop}} {
						if !yield(e, nil) {
							return
						}
					}
				}
			}}
			probe := tool.Build(tool.Spec{Name: "scan_fixture", Schema: map[string]any{"type": "object"}, Run: func(_ context.Context, _ json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
				scans++
				return tool.Text(tool.Capture(tc, raw)), nil
			}})
			root := t.TempDir()
			s := NewSession(Options{Provider: provider, Tools: []tool.CoreTool{probe}, NonStreaming: nonStreaming,
				PermissionMode: permission.ModeBypass, WorkingDir: root, ToolOutputDir: filepath.Join(root, "cmd-output"),
				ToolResultBudget: func() (int, int) { return 256000, 8192 }, MaxToolOutputChars: 5000,
				DisableBackgroundTasks: true, ReportOutputCoverage: true})
			defer s.Close()
			var terminal *harness.Terminal
			for e, err := range s.Prompt(t.Context(), "读取全部扫描证据") {
				if err != nil {
					t.Fatal(err)
				}
				if e.Kind == harness.KindResult {
					terminal = e.Terminal
				}
			}
			if terminal == nil || terminal.Err != nil || terminal.Text != "已读取完整结果。" || scans != 1 || collected != raw {
				t.Fatalf("paging failed: scans=%d calls=%d received=%d terminal=%+v", scans, calls, len(collected), terminal)
			}
		})
	}
}
