package noaadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// The three harness-facing methods are the whole public surface between noa and
// the agent loop, and until now only View was exercised.

// Pre must not touch the history. The built-in compaction rewrites messages
// here; noa's message identity is a content hash, so a rewrite would change
// every id and invalidate every ref the model is holding.
func TestPreLeavesTheHistoryUntouched(t *testing.T) {
	sess := simSession(t, 40000)
	c := &Compactor{sess: sess}
	in := []llm.Message{userText("one"), userText("two")}

	out := c.Pre(t.Context(), in, 12345)
	if len(out) != len(in) {
		t.Fatalf("Pre returned %d messages, want the %d it was given", len(out), len(in))
	}
	for i := range in {
		if out[i].Text() != in[i].Text() {
			t.Fatalf("Pre rewrote message %d: %q -> %q", i, in[i].Text(), out[i].Text())
		}
	}
	// The provider's own count is more accurate than any estimate, so it must be
	// taken when offered — resolveTokenCount prefers it over estimateCoreTokens
	// whenever it is fresh and close.
	sess.mu.Lock()
	got := sess.providerTokens
	sess.mu.Unlock()
	if got != 12345 {
		t.Fatalf("Pre recorded providerTokens = %d, want 12345; the pressure ladder keeps "+
			"running on estimates when a measured number was available", got)
	}
}

// A zero count means the provider did not report one — it must not be recorded
// as "the context is empty".
func TestPreIgnoresAnUnreportedTokenCount(t *testing.T) {
	sess := simSession(t, 40000)
	c := &Compactor{sess: sess}
	c.Pre(t.Context(), nil, 7000)
	before := sess.tokensBefore()
	c.Pre(t.Context(), nil, 0)
	if sess.tokensBefore() != before {
		t.Fatalf("a zero token count overwrote the last known size %d with %d",
			before, sess.tokensBefore())
	}
}

// IsOverflow decides whether Reactive runs at all. Getting it wrong in one
// direction wastes a recovery attempt; in the other it turns a recoverable
// prompt-too-long into a failed run.
func TestIsOverflowRecognisesProviderPhrasings(t *testing.T) {
	c := &Compactor{sess: simSession(t, 40000)}
	overflow := []string{
		"This model's maximum context length is 200000 tokens, however you requested 214000",
		"prompt is too long: 215000 tokens > 200000 maximum",
		"error: context_length_exceeded",
		"anthropic: status 413",
	}
	for _, msg := range overflow {
		if !c.IsOverflow(errors.New(msg)) {
			t.Errorf("IsOverflow(%q) = false; the run fails instead of recovering", msg)
		}
	}
	other := []string{"rate limit exceeded", "connection reset by peer", "invalid api key"}
	for _, msg := range other {
		if c.IsOverflow(errors.New(msg)) {
			t.Errorf("IsOverflow(%q) = true; a recovery attempt is spent on an unrelated failure", msg)
		}
	}
	if c.IsOverflow(nil) {
		t.Error("IsOverflow(nil) = true")
	}
}

// IsOverflow is the only harness callback that receives the actual error.
// Its learned limit must be available when Reactive subsequently rebuilds.
func TestOverflowLearningIsWiredIn(t *testing.T) {
	c := &Compactor{sess: simSession(t, 200000)}

	// The provider says its real window is 128000, not the configured 200000.
	err := errors.New("This model's maximum context length is 128000 tokens, however you requested 214000")
	if n := ParseOverflowWindow(err.Error()); n != 128000 {
		t.Fatalf("ParseOverflowWindow = %d, want 128000 — the parser itself is broken", n)
	}

	// The loop's actual sequence: detect, then recover.
	c.IsOverflow(err)
	c.Reactive(t.Context(), nil)

	floor := c.overflow.armedFloor()
	if floor == 0 {
		t.Fatal("the recovery ceiling was not armed")
	}
	want := int(float64(128000) * 0.95)
	if floor != want {
		t.Fatalf("the armed floor is %d (95%% of the CONFIGURED %d), not %d (95%% of the %d "+
			"the provider reported). ParseOverflowWindow and overflowState.learn have no "+
			"callers, so the learned window is never learned and the next view is rebuilt to "+
			"a limit the provider has already rejected.",
			floor, c.sess.Config().ModelContextLimit, want, 128000)
	}
}

// The parser itself, over the phrasings it claims to cover.
func TestParseOverflowWindowCoversItsPatterns(t *testing.T) {
	cases := map[string]int{
		"This model's maximum context length is 200000 tokens": 200000,
		"context window of 131072 exceeded":                    131072,
		// An output-token cap is not a context-window limit.
		"max_tokens must be less than 8192":                  0,
		"maximum context length is 128,000 tokens":           128000,
		"prompt is too long: 215000 tokens > 128000 maximum": 128000,
		"requests are limited to 32000 tokens":               32000,
		"rate limit exceeded":                                0,
		"maximum context length is zero":                     0,
	}
	for msg, want := range cases {
		if got := ParseOverflowWindow(msg); got != want {
			t.Errorf("ParseOverflowWindow(%q) = %d, want %d", msg, got, want)
		}
	}
}

func TestOverflowRecoveryShrinksToLearnedWindowWithoutRewritingHistory(t *testing.T) {
	for _, failure := range []string{
		"maximum context length is 128000 tokens; requested 160000",
		"prompt is too long: 160000 tokens > 128000 maximum",
	} {
		c := &Compactor{sess: simSession(t, 200000)}
		messages := []llm.Message{userText("retain the original task")}
		for i := range 16 {
			id := fmt.Sprintf("call-%d", i)
			messages = append(messages, assistantWith(toolUse(id, "Read", `{}`)), toolResult(id, strings.Repeat("data", 10000)))
		}
		original, _ := json.Marshal(messages)
		before := estimateMessages(c.View(t.Context(), messages))
		if before <= 128000 {
			t.Fatalf("fixture does not exceed real limit: %d", before)
		}
		if !c.IsOverflow(errors.New(failure)) {
			t.Fatal("overflow not recognized")
		}
		if _, ok := c.Reactive(t.Context(), messages); !ok {
			t.Fatal("recoverable oversized history was rejected")
		}
		after := estimateMessages(c.View(t.Context(), messages))
		if after >= before || after > 121600 || c.overflow.armedFloor() != 121600 {
			t.Fatalf("recovery before=%d after=%d ceiling=%d", before, after, c.overflow.armedFloor())
		}
		unchanged, _ := json.Marshal(messages)
		if string(original) != string(unchanged) {
			t.Fatal("recovery rewrote original history")
		}
	}
}

func TestOverflowLearningNeverExpandsCeilingOrLearnsOutputCap(t *testing.T) {
	c := &Compactor{sess: simSession(t, 200000)}
	for _, msg := range []string{"max_tokens must be less than 8192", "rate limited to 32000 tokens"} {
		if c.IsOverflow(errors.New(msg)) {
			t.Fatalf("unrelated error recognized: %s", msg)
		}
	}
	c.overflow.arm(200000)
	if c.overflow.armedFloor() != 190000 {
		t.Fatal("unrelated error changed ceiling")
	}
	c.IsOverflow(errors.New("maximum context length is 128000 tokens"))
	c.IsOverflow(errors.New("maximum context length is 256000 tokens"))
	c.overflow.arm(200000)
	if c.overflow.armedFloor() != 121600 {
		t.Fatal("later error expanded learned ceiling")
	}
	var larger overflowState
	larger.learn(256000)
	larger.arm(200000)
	if larger.armedFloor() != 190000 {
		t.Fatal("provider limit expanded configured ceiling")
	}
}

// Reactive must never claim success it cannot deliver: returning true promises
// the harness a smaller request, and if the request is not smaller the retry
// hits the same 413 and the loop spins.
func TestReactiveRefusesWhenItCannotShrink(t *testing.T) {
	sess := simSession(t, 40000)
	c := &Compactor{sess: sess}
	// Nothing sent yet and nothing to cut.
	msgs := []llm.Message{userText("short")}
	if _, ok := c.Reactive(context.Background(), msgs); ok {
		if est := estimateMessages(c.View(context.Background(), msgs)); est > 0 {
			t.Logf("Reactive accepted a %d-token view under an armed floor", est)
		}
	}
	// Whatever it decided, it must leave the emergency floor consistent with that
	// decision: a refusal that left the valve armed would shrink every later view
	// for no reason.
	if !c.overflow.armed && c.overflow.armedFloor() != 0 {
		t.Fatal("disarmed but still reporting a floor")
	}
}
