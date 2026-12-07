package application

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPartialCoverageReportPreservesPendingAndCannotProveCompletion(t *testing.T) {
	c := NewCoverage()
	e := Evidence{ID: "inventory", Tool: "inventory", Status: "partial", Payload: json.RawMessage(`{"artifact":"firmware"}`)}
	update := CoverageUpdate{Action: "finalize", Summary: "保存当前证据", Limitations: "组件与候选尚未逐项复核", EvidenceIDs: []string{e.ID}}
	if c.Apply(update, []Evidence{e}, 8) == nil {
		t.Fatal("default finalization bypassed pending enumeration")
	}
	update.Mode = "partial"
	if err := c.Apply(update, []Evidence{e}, 8); err != nil {
		t.Fatal(err)
	}
	if len(c.Pending()) != 1 || c.ValidateReport(8) != nil || c.ValidateCompletion(8) == nil || c.ValidateReport(9) == nil {
		t.Fatal("checkpoint erased work, proved completion or survived a revision change")
	}
	raw, _ := json.Marshal(map[string]any{"auditCoverage": c})
	r := RenderReport(Binding{Run: Run{Analysis: raw}}, nil, nil, []Evidence{e})
	if !strings.Contains(r.Markdown, "阶段结果记录（尚未最终复核）") || !strings.Contains(r.Markdown, "未检查") || !strings.Contains(r.Markdown, "部分覆盖") {
		t.Fatal("partial report hid unfinished checks or work")
	}
	// Even a checkpoint with no outstanding items cannot prove the goal until
	// the explicit final omission review has happened.
	c.Items = map[string]CoverageItem{}
	if c.ValidateCompletion(8) == nil {
		t.Fatal("partial checkpoint silently became a final review")
	}
	update.Mode = "final"
	if err := c.Apply(update, []Evidence{e}, 9); err != nil || c.ValidateCompletion(9) != nil {
		t.Fatal("completed audit could not finalize", err)
	}
}

func TestCachedTriageIDsMatchPersistedReviewIDs(t *testing.T) {
	var payload map[string]json.RawMessage
	_ = json.Unmarshal([]byte(`{"request":{"operation":"triage","path":"firmware"},"items":[{"id":"old-parser-cache-id","kind":"candidate","path":"firmware","category":"credential","offset":42,"excerpt":"fixture context"}]}`), &payload)
	normalizeTriageIDs(payload)
	raw, _ := json.Marshal(payload)
	var result struct {
		Items []struct{ ID, ScanID, Excerpt string }
	}
	_ = json.Unmarshal(raw, &result)
	c := NewCoverage()
	c.Observe(Evidence{ID: "scan", Tool: "triage", Status: "partial", Payload: raw})
	if len(c.Pending()) != 1 || len(result.Items) != 1 || result.Items[0].ID != c.Pending()[0].ID || result.Items[0].ScanID != "old-parser-cache-id" || result.Items[0].Excerpt != "fixture context" {
		t.Fatal("tool result IDs differ from review queue or original metadata was lost")
	}
	normalizeTriageIDs(payload)
	again, _ := json.Marshal(payload)
	if string(again) != string(raw) {
		t.Fatal("normalizing a current index changed its IDs")
	}
}

func coverageEvidence(id, operation, path, status, payload string) Evidence {
	return Evidence{ID: id, Tool: operation, Status: status, Request: &ToolRequest{Operation: operation, Path: path}, Payload: json.RawMessage(payload)}
}
func TestCoverageEnumerationIsNotReviewAndPagesCannotDisappear(t *testing.T) {
	c := NewCoverage()
	e := coverageEvidence("scan", "triage", "firmware", "partial", `{"items":[{"kind":"candidate","category":"credential","path":"firmware","label":"appSecret","offset":128}],"hasMore":true,"nextOffset":40}`)
	c.Observe(e)
	if len(c.Pending()) != 2 || c.Counts()["observed"] != 1 {
		t.Fatalf("bad page obligations: %+v", c.Counts())
	}
	var candidate, query string
	for _, item := range c.Pending() {
		if item.Kind == "query" {
			query = item.ID
		} else {
			candidate = item.ID
		}
	}
	in := CoverageUpdate{Action: "review", IDs: []string{candidate}, Status: "false_positive", Summary: "sample placeholder", Limitations: "only this assignment", EvidenceIDs: []string{e.ID}}
	if c.Apply(in, []Evidence{e}, 2) == nil {
		t.Fatal("scan alone passed contextual review")
	}
	context := coverageEvidence("read", "read", "firmware", "complete", `{"content":"appSecret=fixture-placeholder"}`)
	in.EvidenceIDs = []string{context.ID}
	if err := c.Apply(in, []Evidence{context}, 2); err != nil {
		t.Fatal(err)
	}
	in.IDs = []string{query}
	in.Status = "reviewed"
	if c.Apply(in, []Evidence{context}, 3) == nil {
		t.Fatal("unread page manually marked complete")
	}
	if c.ValidateCompletion(3) == nil {
		t.Fatal("report allowed with unread page")
	}
	page := coverageEvidence("page2", "triage", "firmware", "partial", `{"items":[],"hasMore":false}`)
	page.Request.Offset = 40
	c.Observe(page)
	final := CoverageUpdate{Action: "finalize", Summary: "all selected candidates reviewed", Limitations: "unextracted regions unknown", EvidenceIDs: []string{context.ID}}
	if err := c.Apply(final, []Evidence{context}, 4); err != nil {
		t.Fatal(err)
	}
	if err := c.ValidateCompletion(4); err != nil {
		t.Fatal(err)
	}
	if c.ValidateCompletion(5) == nil {
		t.Fatal("stale final review accepted after evidence change")
	}
	c.Observe(e) // Replaying evidence neither drops the next page nor resets a reviewed candidate.
	if len(c.Pending()) != 0 || c.Items[candidate].Status != "false_positive" {
		t.Fatal("replay lost review state")
	}
}

func TestCoverageRecoveryNeedsAnotherStaticAttemptAndMatchingArtifact(t *testing.T) {
	c := NewCoverage()
	failed := coverageEvidence("failed", "analyze_function", "rootfs/main", "failed", `{"error":"timeout"}`)
	failed.Request.Procedure = "0x1000"
	c.Observe(failed)
	var recovery string
	for _, item := range c.Items {
		if item.Kind == "recovery" {
			recovery = item.ID
		}
	}
	if recovery == "" {
		t.Fatal("failure did not create recovery work")
	}
	in := CoverageUpdate{Action: "review", IDs: []string{recovery}, Status: "blocked", Summary: "decompiler timeout", Limitations: "need code recovery", EvidenceIDs: []string{failed.ID}}
	if c.Apply(in, []Evidence{failed}, 2) == nil {
		t.Fatal("one failure ended analysis")
	}
	code := coverageEvidence("code", "disassemble", "rootfs/other", "partial", `{"result":{"codeAvailable":true,"instructions":[{"address":"0x1000"}]}}`)
	in.Status = "reviewed"
	in.EvidenceIDs = []string{code.ID}
	if c.Apply(in, []Evidence{code}, 2) == nil {
		t.Fatal("other binary code accepted")
	}
	code.Request.Path = "rootfs/main"
	if err := c.Apply(in, []Evidence{code}, 2); err != nil {
		t.Fatal(err)
	}
}

func TestCoverageExtractionRegistersRootsAndGroupsCallsByFunction(t *testing.T) {
	c := NewCoverage()
	c.Observe(coverageEvidence("extract", "extract", "firmware", "partial", `{"outputDirectory":"a/rootfs","recursiveDirectory":"a/rootfs"}`))
	if len(c.Pending()) != 2 {
		t.Fatal("duplicate root or missing source scan")
	}
	c.Observe(coverageEvidence("map", "security_map", "a/rootfs/main", "partial", `{"result":{"sites":[{"address":"0x1004","caller":"0x1000","symbol":"memcpy","function":{"name":"handler"}},{"address":"0x100c","caller":"0x1000","symbol":"recv"}],"hasMore":true,"nextOffset":100}}`))
	code, query := 0, 0
	for _, item := range c.Pending() {
		if item.Kind == "code" {
			code++
		}
		if item.Request != nil && item.Request.Operation == "security_map" && item.Request.Offset == 100 {
			query++
		}
	}
	if code != 1 || query != 1 {
		t.Fatalf("calls not grouped or next page missing: %d %d", code, query)
	}
}

func TestCoveragePartialReportLabelsBlockedWork(t *testing.T) {
	c := NewCoverage()
	for id, item := range c.Items {
		item.Status = "blocked"
		item.Summary = "parser unavailable"
		item.Limitations = "missing dependency"
		c.Items[id] = item
	}
	raw, _ := json.Marshal(map[string]any{"auditCoverage": c})
	var text strings.Builder
	writeAuditLimitations(&text, raw)
	if !strings.Contains(text.String(), "部分覆盖") || strings.Contains(text.String(), "parser unavailable") || strings.Contains(text.String(), "复核记录") {
		t.Fatal(text.String())
	}
}

func TestDecompileFallbackDoesNotReuseInstructionOffsetAsCharacterPage(t *testing.T) {
	c := NewCoverage()
	e := coverageEvidence("timeout", "analyze_function", "firmware", "partial", `{"result":{"analysisIncomplete":true,"codeAvailable":true,"hasMore":true,"nextOffset":100}}`)
	e.Request.Procedure = "0x1000"
	c.Observe(e)
	for _, item := range c.Pending() {
		if item.Kind == "query" && item.Request.Operation == "analyze_function" {
			t.Fatal("fallback instruction offset became a decompiler offset")
		}
	}
	recovery := 0
	for _, item := range c.Pending() {
		if item.Kind == "recovery" {
			recovery++
		}
	}
	if recovery != 1 {
		t.Fatal("fallback did not schedule code recovery")
	}
}

func TestUpgradedBlockedMemoryReviewIsReopenedWithoutErasingEvidence(t *testing.T) {
	review := reviewedPath()
	review.Status = "blocked"
	review.Traces = nil
	c := NewCoverage()
	c.MemoryRecheck = []string{review.SurfaceID}
	reviews := map[string]MemoryReview{}
	for _, surface := range MemorySurfaces {
		r := review
		r.SurfaceID = surface.ID
		reviews[surface.ID] = r
	}
	raw, _ := json.Marshal(map[string]any{"auditCoverage": c, "memorySafety": reviews})
	if len(PendingMemorySurfaces(raw)) != 1 {
		t.Fatal("old blockage not revisited after recovery tools upgrade")
	}
	if MemoryReviews(raw)[review.SurfaceID].Attempts != review.Attempts {
		t.Fatal("historical evidence changed")
	}
}
