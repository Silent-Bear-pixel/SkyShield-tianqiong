package application

import (
	"encoding/json"
	"testing"
)

func TestProtocolDiscoverySchedulesMappedReferencesAndRealCode(t *testing.T) {
	c := NewCoverage()
	scan := coverageEvidence("triage", "triage", "firmware", "partial", `{"items":[
		{"kind":"candidate","category":"http_input","artifactKind":"binary","path":"rootfs/httpd","label":"Content-Length","query":"Content-Length","offset":64},
		{"kind":"candidate","category":"wifi_input","artifactKind":"unknown","path":"firmware","label":"ieee80211_rx","query":"ieee80211_rx","offset":16}
	],"hasMore":true,"nextOffset":40}`)
	c.Observe(scan)
	search := ToolRequest{Operation: "search_strings", Path: "rootfs/httpd", Query: "Content-Length", Backend: "ghidra"}
	if c.Items[requestID(search)].Status != "pending" {
		t.Fatal("HTTP clue did not schedule a mapped-address query")
	}
	raw := c.Items[triageCoverageID("candidate", "firmware", "wifi_input", 16)]
	if raw.Request == nil || raw.Request.Operation != "read" || raw.Request.Offset != 0 {
		t.Fatal("raw file offset was used as a code address", raw)
	}
	e := Evidence{ID: "strings", Status: "partial", Request: &search,
		Payload: json.RawMessage(`{"result":{"matches":[{"address":"0x402000"}],"hasMore":true,"nextOffset":100}}`)}
	c.Observe(e)
	next := search
	next.Offset = 100
	if c.Items[requestID(next)].Category != "http_input" {
		t.Fatal("additional protocol occurrences were not preserved")
	}
	xref := ToolRequest{Operation: "xrefs", Path: search.Path, Address: "0x402000", Backend: "ghidra"}
	if c.Items[requestID(xref)].Category != "http_input" {
		t.Fatal("mapped string did not schedule xrefs")
	}
	e = Evidence{ID: "xref", Status: "partial", Request: &xref,
		Payload: json.RawMessage(`{"result":{"references":[{"from":"0x401020","function":{"address":"0x401000"}},{"from":"0x401038","function":{"address":"0x401000"}}]}}`)}
	c.Observe(e)
	c.Observe(e)
	code := c.Items[coverageID("code", search.Path, "0x401000")]
	if code.Request == nil || code.Request.Operation != "analyze_function" || code.Request.Procedure != "0x401000" || code.Status != "pending" {
		t.Fatal("protocol references did not lead to pending code analysis", code)
	}
	if c.Apply(CoverageUpdate{Action: "review", IDs: []string{code.ID}, Status: "reviewed", Summary: "looked up string", Limitations: "code not read", EvidenceIDs: []string{e.ID}}, []Evidence{e}, 2) == nil {
		t.Fatal("string references were accepted as code review")
	}
	codeIndex, pageIndex, codeCount := -1, -1, 0
	for i, item := range c.Pending() {
		if item.Kind == "code" {
			codeIndex, codeCount = i, codeCount+1
		}
		if item.Request != nil && item.Request.Operation == "triage" && item.Request.Offset == 40 {
			pageIndex = i
		}
	}
	if codeCount != 1 || codeIndex < 0 || pageIndex <= codeIndex {
		t.Fatal("generic enumeration starved code analysis or duplicated the same function", c.Pending())
	}
}

func TestSecurityMapOffersExecutableAnalysisAndDisassemblyFallback(t *testing.T) {
	c := NewCoverage()
	c.Observe(coverageEvidence("map", "security_map", "driver", "partial", `{"result":{"sites":[
		{"address":"0x1004","caller":"0x1000","category":"wifi_input","symbol":"wlan_rx_data"},
		{"address":"0x2004","category":"sink","symbol":"memcpy"}
	]}}`))
	for _, want := range []struct{ location, operation, category string }{{"0x1000", "analyze_function", "wifi_input"}, {"0x2004", "disassemble", "memory_sink"}} {
		item := c.Items[coverageID("code", "driver", want.location)]
		if item.Request == nil || item.Request.Operation != want.operation || item.Category != want.category || item.Request.Backend != "ghidra" {
			t.Fatal("missing executable static follow-up", item)
		}
	}
}

func TestMemoryDiscoveryUpgradePreservesReviewsAndRefreshesOldPagesOnce(t *testing.T) {
	c := NewCoverage()
	c.MemoryDiscoveryVersion = 0
	c.Review = &CoverageReview{Mode: "final", Revision: 9}
	c.query(ToolRequest{Operation: "triage", Path: "firmware", Offset: 40}, "old page", "old-evidence")
	for id, item := range c.Items {
		item.Status, item.EvidenceIDs = "observed", []string{"old-evidence"}
		c.Items[id] = item
	}
	c.Items["reviewed"] = CoverageItem{ID: "reviewed", Kind: "candidate", Status: "false_positive", Summary: "fixture placeholder", EvidenceIDs: []string{"old-context"}}
	if !c.UpgradeMemoryDiscovery() || c.Review != nil || len(c.MemoryRecheck) != 3 || len(c.Pending()) != 2 {
		t.Fatal("old discovery was not refreshed", c)
	}
	if c.Items["reviewed"].Status != "false_positive" || c.Items["reviewed"].EvidenceIDs[0] != "old-context" {
		t.Fatal("previous evidence or disposition erased")
	}
	c.Observe(coverageEvidence("fresh", "triage", "firmware", "partial", `{"hasMore":true,"nextOffset":40}`))
	if c.UpgradeMemoryDiscovery() || len(c.Pending()) != 1 {
		t.Fatal("resume restarted finished discovery or dropped an old page")
	}
}
