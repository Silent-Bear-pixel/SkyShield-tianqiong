package application

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
)

const memoryEvidenceID = "11111111-1111-4111-8111-111111111111"

func reviewedPath() MemoryReview {
	return MemoryReview{SurfaceID: "wifi", Status: "analyzed", Coverage: "RX management IE parser", Reason: "length lacks upper bound", Attempts: "decompiled parser and caller", Limitations: "Action frames remain unknown", EvidenceIDs: []string{memoryEvidenceID}, Traces: []MemoryTrace{{Source: "RX callback at image:0x1000", Length: "IE byte length", Capacity: "stack array 32 bytes", Sink: "copy at image:0x1020", Bounds: "no upper bound on length", Arithmetic: "unsigned byte promoted to int", Lifetime: "stack only", Verdict: "risk", EvidenceIDs: []string{memoryEvidenceID}}}}
}

func TestMemoryReviewRequiresCodeNotStringMatches(t *testing.T) {
	r := reviewedPath()
	for _, tool := range []string{"strings", "rules", "search_procedures", "xrefs"} {
		if r.ValidateEvidence([]Evidence{{ID: memoryEvidenceID, Tool: tool, Status: "complete"}}) == nil {
			t.Fatal("accepted enumeration as completed code analysis", tool)
		}
	}
	if err := r.ValidateEvidence([]Evidence{{ID: memoryEvidenceID, Tool: "analyze_function", Status: "partial"}}); err != nil {
		t.Fatal(err)
	}
	if r.ValidateEvidence([]Evidence{{ID: memoryEvidenceID, Tool: "analyze_function", Status: "failed"}}) == nil {
		t.Fatal("failed decompilation became a completed path")
	}
	r.Traces[0].Capacity = ""
	if r.Validate() == nil {
		t.Fatal("missing destination capacity accepted")
	}
}

func TestBlockedMemoryNeedsAnAttemptAndCannotProveAbsence(t *testing.T) {
	r := reviewedPath()
	r.Status, r.Traces = "blocked", nil
	if r.ValidateEvidence([]Evidence{{ID: memoryEvidenceID, Tool: "inventory", Status: "complete"}}) == nil {
		t.Fatal("inventory alone skipped reverse engineering")
	}
	if err := r.ValidateEvidence([]Evidence{{ID: memoryEvidenceID, Tool: "prepare_program", Status: "unavailable"}}); err != nil {
		t.Fatal(err)
	}
	r.Status = "not_applicable"
	if r.ValidateEvidence([]Evidence{{ID: memoryEvidenceID, Tool: "prepare_program", Status: "unavailable"}}) == nil {
		t.Fatal("unavailable tool proved non-applicability")
	}
	r.SurfaceID = "binary"
	if r.Validate() == nil {
		t.Fatal("binary review skipped")
	}
}

func TestMemoryReviewRejectsForeignPathEvidence(t *testing.T) {
	r := reviewedPath()
	if r.ValidateEvidence(nil) == nil {
		t.Fatal("unscoped evidence accepted")
	}
	r.Traces[0].EvidenceIDs = []string{"22222222-2222-4222-8222-222222222222"}
	if r.Validate() == nil {
		t.Fatal("path references evidence outside this review")
	}
}

func TestMemoryCoverageRestartsFromPersistedEvidenceAndBlocksFalsePass(t *testing.T) {
	reviews := map[string]MemoryReview{}
	for _, surface := range MemorySurfaces {
		r := reviewedPath()
		r.SurfaceID, r.Status, r.Traces = surface.ID, "blocked", nil
		reviews[surface.ID] = r
	}
	raw, _ := json.Marshal(map[string]any{"memorySafety": reviews})
	if len(PendingMemorySurfaces(raw)) != 0 {
		t.Fatal("lost persisted blocked reviews")
	}
	if ValidateMemoryCompletion(raw, []CheckResult{{CheckID: "BIN-02", Status: "pass"}}) == nil {
		t.Fatal("blocked paths accepted as pass")
	}
	if err := ValidateMemoryCompletion(raw, []CheckResult{{CheckID: "BIN-02", Status: "unknown"}}); err != nil {
		t.Fatal(err)
	}
	delete(reviews, "wifi")
	raw, _ = json.Marshal(map[string]any{"memorySafety": reviews})
	if err := ValidateMemoryCompletion(raw, nil); err == nil || !strings.Contains(err.Error(), "wifi") {
		t.Fatal("Wi-Fi silently omitted", err)
	}
	if len(PendingMemorySurfaces(json.RawMessage(`{"architecture":"ARM"}`))) != len(MemorySurfaces) {
		t.Fatal("legacy profile incorrectly considered analyzed")
	}
}

type shallowAuditStore struct{ Store }

func (shallowAuditStore) Binding(context.Context, airuntime.TaskExecution) (Binding, error) {
	return Binding{Run: Run{Analysis: json.RawMessage(`{}`)}}, nil
}
func (shallowAuditStore) Checks(context.Context, int, string, string) ([]CheckResult, error) {
	checks := []CheckResult{}
	for _, c := range Baseline {
		checks = append(checks, CheckResult{CheckID: c.ID, Status: "unknown", Reason: "not inspected"})
	}
	return checks, nil
}
func TestAllUnknownBaselineCannotFinishWithoutMemoryAnalysis(t *testing.T) {
	f := &Facade{Store: shallowAuditStore{}}
	if _, err := f.Report(context.Background(), airuntime.TaskExecution{}); err == nil || !strings.Contains(err.Error(), "firmware_memory_review") {
		t.Fatal("shallow audit generated final report", err)
	}
}
