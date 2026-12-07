package tool

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func parseOutputPage(t *testing.T, raw string, budget int) OutputPage {
	t.Helper()
	var page OutputPage
	if len(raw) > budget || !utf8.ValidString(raw) || json.Unmarshal([]byte(raw), &page) != nil || page.Kind != "tool_output_page" {
		t.Fatalf("invalid page: size=%d budget=%d raw=%s", len(raw), budget, raw)
	}
	return page
}

func TestOutputPagesReconstructExactJSONAcrossResume(t *testing.T) {
	dir := t.TempDir()
	s := NewOutputStore(dir)
	raw := `{"observations":[` + strings.Repeat(`{"host":"192.168.1.5","evidence":"发现🙂<>&\n"},`, 1800) + `{"id":9007199254740993}],"status":"partial","observationCount":1801}`
	const budget = 4096
	first, err := s.Capture(raw, "scan_fixture", "scan-1", budget)
	if err != nil {
		t.Fatal(err)
	}
	page := parseOutputPage(t, first, budget)
	if !page.HasMore || page.Coverage.InputComplete || page.Coverage.UnreadBytes == 0 || !strings.Contains(string(page.Preview), `"status":"partial"`) {
		t.Fatal("first page concealed incomplete evidence", first)
	}
	got := page.Content
	// A fresh store represents a new Agent round or process. Its progress must
	// come from disk, not an in-memory cursor. Re-reading must not double-count.
	s = NewOutputStore(dir)
	retry, err := s.Read(OutputPageRequest{OutputID: page.OutputID}, budget)
	if err != nil {
		t.Fatal(err)
	}
	if again := parseOutputPage(t, retry, budget); again.Content != page.Content || again.Coverage.ReturnedBytes != page.Coverage.ReturnedBytes {
		t.Fatal("retry changed data or counted the same range twice")
	}
	for pages := 0; page.HasMore; pages++ {
		if pages > 300 || page.NextOffset == nil || *page.NextOffset <= page.Offset {
			t.Fatal("paging made no progress", page)
		}
		next, err := s.Read(OutputPageRequest{OutputID: page.OutputID, Offset: *page.NextOffset}, budget)
		if err != nil {
			t.Fatal(err)
		}
		previousEnd := page.EndOffset
		page = parseOutputPage(t, next, budget)
		if page.Offset != previousEnd {
			t.Fatal("skipped bytes")
		}
		got += page.Content
	}
	if got != raw || !json.Valid([]byte(got)) || !page.Coverage.InputComplete || page.Coverage.UnreadBytes != 0 || page.Coverage.Analysis != "not_verified" {
		t.Fatal("lost evidence or claimed analysis was verified", page.Coverage)
	}
	if notice := s.UnreadNotice(); notice != "" {
		t.Fatal("completed delivery still reports unread data", notice)
	}
}

func TestOutputPagesTrackGapsAndRejectInvalidOffsets(t *testing.T) {
	dir := t.TempDir()
	s := NewOutputStore(dir)
	raw := strings.Repeat("🙂扫描内容\n", 5000)
	first, err := s.Capture(raw, "scan", "call-1", 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := parseOutputPage(t, first, 2048)
	end, err := s.Read(OutputPageRequest{OutputID: p.OutputID, Offset: int64(len(raw))}, 2048)
	if err != nil {
		t.Fatal(err)
	}
	last := parseOutputPage(t, end, 2048)
	if last.HasMore || last.Coverage.InputComplete || last.Coverage.UnreadBytes != int64(len(raw))-p.EndOffset || !strings.Contains(s.UnreadNotice(), "不能视为已分析") {
		t.Fatal("jumping to EOF incorrectly completed delivery", last.Coverage)
	}
	for _, req := range []OutputPageRequest{
		{OutputID: p.OutputID, Offset: -1}, {OutputID: p.OutputID, Offset: int64(len(raw)) + 1},
		{OutputID: p.OutputID, Offset: 1}, {OutputID: "../outside"}, {OutputID: p.OutputID, MaxBytes: -1},
	} {
		if _, err := s.Read(req, 2048); err == nil {
			t.Fatal("accepted invalid page request", req)
		}
	}
	if _, err := NewOutputStore(t.TempDir()).Read(OutputPageRequest{OutputID: p.OutputID}, 2048); err == nil {
		t.Fatal("read an output owned by another session")
	}
	name := filepath.Join(dir, p.OutputID+".txt")
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("outside-data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, name); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(OutputPageRequest{OutputID: p.OutputID}, 2048); err == nil {
		t.Fatal("followed an output symlink")
	}
}

func TestOutputIndexPaginationAndChangedSnapshot(t *testing.T) {
	dir := t.TempDir()
	s := NewOutputStore(dir)
	ids := map[string]bool{}
	for range 9 {
		raw, err := s.Capture(strings.Repeat("evidence", 3000), "scan", "call", 2048)
		if err != nil {
			t.Fatal(err)
		}
		ids[parseOutputPage(t, raw, 2048).OutputID] = true
	}
	after := ""
	for {
		raw, err := s.Read(OutputPageRequest{AfterID: after}, 1024)
		if err != nil {
			t.Fatal(err)
		}
		var index struct {
			Items []outputIndexItem `json:"items"`
			Next  string            `json:"nextAfterId"`
			More  bool              `json:"hasMore"`
		}
		if len(raw) > 1024 || json.Unmarshal([]byte(raw), &index) != nil || len(index.Items) == 0 {
			t.Fatal("invalid index page", raw)
		}
		for _, item := range index.Items {
			if !ids[item.ID] {
				t.Fatal("index skipped or repeated snapshot", item.ID)
			}
			delete(ids, item.ID)
		}
		after = index.Next
		if !index.More {
			break
		}
	}
	if len(ids) != 0 {
		t.Fatal("index omitted snapshots", ids)
	}
	if err := os.WriteFile(filepath.Join(dir, after+".txt"), []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(OutputPageRequest{OutputID: after}, 2048); err == nil {
		t.Fatal("accepted modified snapshot")
	}
}

func TestOutputStoreCannotBeRedirectedOutsideSession(t *testing.T) {
	other := NewOutputStore(filepath.Join(t.TempDir(), "cmd-output"))
	id, err := other.Save(strings.Repeat("private evidence", 1000), "scan", "call")
	if err != nil {
		t.Fatal(err)
	}
	redirect := filepath.Join(t.TempDir(), "cmd-output")
	if err := os.Symlink(other.dir, redirect); err != nil {
		t.Fatal(err)
	}
	s := NewOutputStore(redirect)
	if _, err := s.Read(OutputPageRequest{OutputID: id}, 4096); err == nil {
		t.Fatal("output store followed a cross-session symlink")
	}
	if _, err := s.Save("data", "scan", "call"); err == nil {
		t.Fatal("output store wrote outside its session")
	}
}

func TestOutputCoverageSurvivesSavedReportReplacement(t *testing.T) {
	s := NewOutputStore(t.TempDir())
	if _, err := s.Save(strings.Repeat("evidence", 1000), "scan", "call"); err != nil {
		t.Fatal(err)
	}
	answer := s.AnnotateAnswer("# 已保存报告")
	if !strings.Contains(answer, "尚未完整读取") || s.AnnotateAnswer(answer) != answer {
		t.Fatal("replacing the final answer lost or duplicated coverage gaps")
	}
}
