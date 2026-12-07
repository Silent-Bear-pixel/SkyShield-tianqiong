package harness

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

func TestToolResultBudgetUsesContextHistoryAndReplyReservation(t *testing.T) {
	raw := `{"evidence":"` + strings.Repeat("record ", 22000) + `","status":"partial"}`
	lengths := map[string]int{}
	for _, test := range []struct {
		name           string
		history, reply int
	}{
		{"roomy", 0, 8192}, {"long_history", 180000, 8192}, {"large_reply", 0, 100000},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := &loop{outputs: tool.NewOutputStore(t.TempDir()), in: QueryInput{ToolResultBudget: func() (int, int) { return 128000, test.reply }}}
			b := newRoundOutputBudget(l)
			b.prepare(llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("h", test.history))}}, llm.Message{}, llm.Usage{})
			res := b.capture(t.Context(), &tool.ToolContext{ToolUseID: "call"}, "scan", tool.Text(raw))
			if res.IsError {
				t.Fatal(res.Flatten())
			}
			got := res.Flatten()
			if test.name == "roomy" {
				if got != raw || len(got) < 8192 {
					t.Fatal("available context was ignored or large output was unnecessarily summarized")
				}
				lengths[test.name] = len(got)
			} else {
				var p tool.OutputPage
				if json.Unmarshal([]byte(got), &p) != nil || !p.HasMore || p.Coverage.UnreadBytes == 0 || len(p.Content) < 8192 {
					t.Fatal("missing adaptive page and unread coverage", got)
				}
				lengths[test.name] = len(p.Content)
			}
		})
	}
	if lengths["long_history"] >= lengths["roomy"] || lengths["large_reply"] >= lengths["roomy"] {
		t.Fatal("budget did not shrink with history or reply reservation", lengths)
	}
}

func TestToolResultBudgetSharedByParallelCallsAndContentBlocks(t *testing.T) {
	l := &loop{outputs: tool.NewOutputStore(t.TempDir()), in: QueryInput{ToolResultBudget: func() (int, int) { return 32000, 8192 }}}
	b := newRoundOutputBudget(l)
	asst := llm.Message{}
	for range 8 {
		asst.Content = append(asst.Content, llm.ContentBlock{Type: llm.BlockToolUse, Name: "scan", Input: []byte(`{}`)})
	}
	b.prepare(llm.CompletionRequest{}, asst, llm.Usage{})
	available := b.remaining + len(asst.Content)*1024
	var wg sync.WaitGroup
	sizes := make(chan int, 8)
	for range 8 {
		wg.Go(func() {
			res := tool.Result{IsError: true, Content: []llm.ContentBlock{llm.TextBlock(strings.Repeat("a", 20000)), llm.TextBlock(strings.Repeat("b", 20000))}}
			got := b.capture(t.Context(), &tool.ToolContext{}, "scan", res)
			if !got.IsError || len(got.Content) != 1 || !json.Valid([]byte(got.Flatten())) {
				t.Error("lost error semantics or failed to bound multi-block output")
			}
			sizes <- len(got.Flatten())
		})
	}
	wg.Wait()
	close(sizes)
	total := 0
	for size := range sizes {
		total += size
	}
	if total > available {
		t.Fatalf("parallel tools exceeded shared allowance: %d > %d", total, available)
	}
}

func TestToolResultBudgetHonorsProviderUsageAndCancellation(t *testing.T) {
	l := &loop{outputs: tool.NewOutputStore(t.TempDir()), in: QueryInput{ToolResultBudget: func() (int, int) { return 32000, 8192 }}}
	b := newRoundOutputBudget(l)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if res := b.capture(ctx, &tool.ToolContext{}, "scan", tool.Text("data")); !res.IsError {
		t.Fatal("blocked indefinitely awaiting a cancelled model response")
	}
	b.prepare(llm.CompletionRequest{}, llm.Message{}, llm.Usage{InputTokens: 30000})
	got := b.capture(t.Context(), &tool.ToolContext{}, "scan", tool.Text(strings.Repeat("record", 20000)))
	var page tool.OutputPage
	if json.Unmarshal([]byte(got.Flatten()), &page) != nil || len(got.Flatten()) > 1024 || page.Coverage.InputComplete || !page.HasMore {
		t.Fatal("ignored actual provider usage or falsely completed an unread result", got.Flatten())
	}
}

func TestToolResultBudgetUsesMeasuredInputInsteadOfLargerByteEstimate(t *testing.T) {
	// Long firmware sessions contain paths, escaped JSON and decompiled code.
	// A bytes/2 estimate can exceed the window while the provider reports ample
	// space. Taking max(estimate, measured) permanently starves result pages.
	l := &loop{outputs: tool.NewOutputStore(t.TempDir()), in: QueryInput{ToolResultBudget: func() (int, int) { return 900000, 8192 }}}
	b := newRoundOutputBudget(l)
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("firmware/path ", 160000))}}
	if resultRequestTokens(req) <= 900000 {
		t.Fatal("fixture must reproduce the overestimate")
	}
	b.prepare(req, llm.Message{}, llm.Usage{InputTokens: 748000, CacheReadTokens: 747000})
	raw := `{"pending":"` + strings.Repeat("artifact ", 2000) + `"}`
	got := b.capture(t.Context(), &tool.ToolContext{ToolUseID: "coverage"}, "firmware_coverage", tool.Text(raw))
	if got.IsError || got.Flatten() != raw {
		t.Fatalf("measured free context was ignored: returned %d of %d bytes", len(got.Flatten()), len(raw))
	}
	// Cached tokens are already included in InputTokens; counting them twice
	// would reproduce the same starvation for nearly fully cached prompts.
	id, err := l.outputs.Save(strings.Repeat("code ", 15000), "firmware_analyze", "code")
	if err != nil {
		t.Fatal(err)
	}
	b = newRoundOutputBudget(l)
	b.prepare(req, llm.Message{}, llm.Usage{InputTokens: 748000, CacheReadTokens: 747000})
	got = b.capture(t.Context(), &tool.ToolContext{}, tool.ReadToolOutputName, tool.Result{OutputPage: &tool.OutputPageRequest{OutputID: id}})
	var page tool.OutputPage
	if json.Unmarshal([]byte(got.Flatten()), &page) != nil || len(page.Content) < 16000 {
		t.Fatal("resumed evidence pages are still starved")
	}
}

func TestToolResultStorageFailureIsExplicitAndBounded(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	l := &loop{outputs: tool.NewOutputStore(blocked), in: QueryInput{ToolResultBudget: func() (int, int) { return 32000, 8192 }}}
	b := newRoundOutputBudget(l)
	b.prepare(llm.CompletionRequest{}, llm.Message{}, llm.Usage{InputTokens: 30000})
	raw := `{"evidence":"` + strings.Repeat("<>&证据", 10000) + `","status":"failed"}`
	got := b.capture(t.Context(), &tool.ToolContext{}, "scan", tool.Text(raw))
	if !got.IsError || len(got.Flatten()) > 1024 || !json.Valid([]byte(got.Flatten())) || !strings.Contains(got.Flatten(), "tool_output_unavailable") || strings.Contains(got.Flatten(), "fullOutputFile") {
		t.Fatal("storage failure invented successful complete evidence or escaped its budget", got.Flatten())
	}
}

func TestCoverageNoticeDoesNotCorruptMachineParsedAnswers(t *testing.T) {
	dir := t.TempDir()
	if _, err := tool.NewOutputStore(dir).Save(strings.Repeat("evidence", 5000), "scan", "call"); err != nil {
		t.Fatal(err)
	}
	m := &scriptedModel{turns: [][]llm.StreamEvent{textTurn(`{"state":"partial"}`)}}
	term := drain(t, QueryInput{Messages: []llm.Message{llm.UserText("structured result")}, ToolOutputDir: dir}, QueryDeps{CallModel: m.call})
	if !json.Valid([]byte(term.Text)) || term.Text != `{"state":"partial"}` {
		t.Fatal("coverage footer corrupted a machine-parsed response", term.Text)
	}
}

func TestCompletedToolSurvivesCancellationBeforeModelBudgetIsKnown(t *testing.T) {
	s := tool.NewOutputStore(t.TempDir())
	l := &loop{outputs: s, in: QueryInput{ToolResultBudget: func() (int, int) { return 32000, 8192 }}}
	b := newRoundOutputBudget(l) // the model has not finished streaming
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	raw := strings.Repeat("finished evidence", 3000)
	got := b.capture(ctx, &tool.ToolContext{ToolUseID: "finished"}, "scan", tool.Text(raw))
	if !got.IsError || !strings.Contains(got.Flatten(), "saved as") {
		t.Fatal("discarded a completed tool result", got.Flatten())
	}
	index, err := s.Read(tool.OutputPageRequest{}, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var listing struct {
		Items []struct {
			ID       string              `json:"outputId"`
			Coverage tool.OutputCoverage `json:"coverage"`
		} `json:"items"`
	}
	if json.Unmarshal([]byte(index), &listing) != nil || len(listing.Items) != 1 || listing.Items[0].Coverage.ReturnedBytes != 0 {
		t.Fatal("incorrect cancelled delivery coverage", index)
	}
	page, err := s.Read(tool.OutputPageRequest{OutputID: listing.Items[0].ID}, len(raw)+2048)
	var restored tool.OutputPage
	if err != nil || json.Unmarshal([]byte(page), &restored) != nil || restored.Content != raw {
		t.Fatal("could not recover the completed result", err)
	}
}
