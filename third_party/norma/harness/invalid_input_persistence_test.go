package harness

import (
	"context"
	"encoding/json"
	"iter"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// A malformed second call must not poison the durable recorder or lose the
// successful first call. The model can correct the input on the next turn.
func TestMalformedToolInputPersistsAndRecovers(t *testing.T) {
	for _, sync := range []bool{false, true} {
		for name, malformed := range map[string]string{
			"hex":            `{"offset":0x100}`,
			"trailing_comma": `{"offset":256,}`,
			"truncated":      `{"offset":`,
			"bad_escape":     `{"query":"\x41"}`,
		} {
			mode := "stream/"
			if sync {
				mode = "sync/"
			}
			t.Run(mode+name, func(t *testing.T) {
				var runs atomic.Int32
				probe := tool.Build(tool.Spec{
					Name: "probe",
					// No required properties: replacing a malformed call with {}
					// would incorrectly run this tool with defaults.
					Schema: map[string]any{"type": "object"},
					Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
						return permission.Allowed()
					},
					Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
						runs.Add(1)
						return tool.Text("saved observation"), nil
					},
				})
				store := transcript.NewStore(t.TempDir())
				writer := store.NewWriter("invalid-input", "")
				calls := 0
				next := func(req llm.CompletionRequest) llm.Message {
					calls++
					if _, err := json.Marshal(req.Messages); err != nil {
						t.Fatalf("invalid next request: %v", err)
					}
					use := func(id, raw string) llm.ContentBlock {
						return llm.ContentBlock{Type: llm.BlockToolUse, ID: id, Name: "probe", Input: []byte(raw)}
					}
					switch calls {
					case 1:
						return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{use("good", `{"offset":0}`), use("bad", malformed)}}
					case 2:
						var rejected bool
						for _, msg := range req.Messages {
							for _, b := range msg.Content {
								if b.ToolUseID == "bad" && b.IsError {
									rejected = true
								}
							}
						}
						if !rejected || runs.Load() != 1 {
							t.Fatalf("bad call not rejected: rejected=%v runs=%d", rejected, runs.Load())
						}
						return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{use("corrected", `{"offset":256}`)}}
					default:
						return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}
					}
				}
				deps := QueryDeps{CallModelSync: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
					m := next(req)
					return m, "end_turn", llm.Usage{}, nil
				}, CallModel: func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						for _, b := range next(req).Content {
							if b.Type == llm.BlockToolUse {
								if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, nil) {
									return
								}
								if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(b.Input)}, nil) {
									return
								}
							} else if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: b.Text}, nil) {
								return
							}
						}
						yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
					}
				}}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				in := QueryInput{Messages: []llm.Message{llm.UserText("go")}, Tools: tool.NewRegistry(probe), PermissionMode: permission.ModeBypass, Recorder: writer, NonStreaming: sync}
				var terminal *Terminal
				for ev, err := range Query(ctx, in, deps) {
					if err != nil {
						t.Fatal(err)
					}
					if ev.Kind == KindResult {
						terminal = ev.Terminal
					}
				}
				if terminal == nil || terminal.Reason != ReasonCompleted || writer.Err() != nil {
					t.Fatalf("terminal=%+v writer=%v", terminal, writer.Err())
				}
				if runs.Load() != 2 || calls != 3 {
					t.Fatalf("runs=%d calls=%d", runs.Load(), calls)
				}
				records, err := store.Load(store.MainPath("invalid-input"))
				if err != nil {
					t.Fatal(err)
				}
				messages, _ := transcript.Messages(records)
				encoded, err := json.Marshal(messages)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(encoded), transcript.UncertainToolOutcome) {
					t.Fatal("confirmed validation error became an uncertain call on resume")
				}
				var preserved bool
				for _, msg := range messages {
					for _, use := range msg.ToolUses() {
						if use.ID == "bad" && string(use.ToolInput()) == malformed {
							preserved = true
						}
					}
				}
				if !preserved {
					t.Fatal("raw invalid arguments were lost from durable history")
				}
				// Continue from the persisted history. Previously completed tools
				// must not be re-executed merely because the session resumed.
				in.Messages = messages
				in.Recorder = store.ResumeWriter("invalid-input", transcript.LastUUID(records))
				for ev, err := range Query(ctx, in, deps) {
					if err != nil {
						t.Fatal(err)
					}
					if ev.Kind == KindResult && ev.Terminal.Reason != ReasonCompleted {
						t.Fatalf("resume: %+v", ev.Terminal)
					}
				}
				if runs.Load() != 2 {
					t.Fatal("resume replayed tools")
				}
			})
		}
	}
}

func TestRawInputOptInPreservesMalformedArgumentsWithRecorder(t *testing.T) {
	raw := `{"content":[{"a":1,},],}`
	var got json.RawMessage
	store := transcript.NewStore(t.TempDir())
	writer := store.NewWriter("raw-input", "")
	m := &scriptedSyncModel{turns: []syncTurn{syncToolTurn("raw", "Lenient", raw), syncTextTurn("done")}}
	in := QueryInput{Messages: []llm.Message{llm.UserText("go")}, Tools: tool.NewRegistry(recordingSpec("Lenient", true, &got)),
		PermissionMode: permission.ModeBypass, Recorder: writer, NonStreaming: true}
	for ev, err := range Query(context.Background(), in, QueryDeps{CallModelSync: m.call}) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == KindResult && ev.Terminal.Reason != ReasonCompleted {
			t.Fatalf("terminal=%+v", ev.Terminal)
		}
	}
	if string(got) != raw || writer.Err() != nil {
		t.Fatalf("raw=%q writer=%v", got, writer.Err())
	}
}

func TestRealJournalWriteFailureStillStopsBeforeTool(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	// A directory where the JSONL file belongs produces a real storage error.
	if err := os.Mkdir(store.MainPath("blocked"), 0700); err != nil {
		t.Fatal(err)
	}
	writer := store.NewWriter("blocked", "")
	var got json.RawMessage
	m := &scriptedSyncModel{turns: []syncTurn{syncToolTurn("c1", "Ordinary", `{"content":[]}`)}}
	in := QueryInput{Messages: []llm.Message{llm.UserText("go")}, Tools: tool.NewRegistry(recordingSpec("Ordinary", false, &got)),
		PermissionMode: permission.ModeBypass, Recorder: writer, NonStreaming: true}
	var terminal *Terminal
	for ev, err := range Query(context.Background(), in, QueryDeps{CallModelSync: m.call}) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == KindResult {
			terminal = ev.Terminal
		}
	}
	if terminal == nil || terminal.Reason != ReasonPersistenceError || terminal.Err == nil || writer.Err() == nil {
		t.Fatalf("storage failure was hidden: terminal=%+v writer=%v", terminal, writer.Err())
	}
	if got != nil {
		t.Fatal("tool ran without durable intent")
	}
}
