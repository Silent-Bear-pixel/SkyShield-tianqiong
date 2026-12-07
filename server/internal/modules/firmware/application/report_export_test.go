package application

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type reportSnapshotStore struct {
	Store
	run            Run
	reads          int
	changeRevision bool
}

func (s *reportSnapshotStore) GetRun(context.Context, int, string, string) (*Run, error) {
	s.reads++
	v := s.run
	if s.changeRevision && s.reads > 1 {
		v.Revision++
	}
	return &v, nil
}
func (s *reportSnapshotStore) Checks(context.Context, int, string, string) ([]CheckResult, error) {
	return nil, nil
}
func (s *reportSnapshotStore) Findings(context.Context, int, string, string) ([]Finding, error) {
	return []Finding{{Name: "原始漏洞", PoC: "curl http://fixture.invalid"}}, nil
}
func (s *reportSnapshotStore) EvidenceList(context.Context, int, string, string, int, int) ([]Evidence, int64, error) {
	return nil, 0, nil
}
func (s *reportSnapshotStore) Images(context.Context, int, string, int, int) ([]Image, int64, error) {
	return []Image{{ID: "image", DisplayName: "fixture.bin"}}, 1, nil
}

func TestHistoricalExportUsesCurrentTemplateWithoutRewritingSavedAudit(t *testing.T) {
	c := NewCoverage()
	c.Review = &CoverageReview{Mode: "partial", Limitations: "历史阶段交付原因", Revision: 7}
	analysis, _ := json.Marshal(map[string]any{"auditCoverage": c})
	s := &reportSnapshotStore{run: Run{ImageID: "image", Revision: 7, Analysis: analysis, Report: "# Old\n> **阶段报告：审计尚未完成** 待处理工作 1 项。\n### 内存安全专项覆盖\nold details"}}
	f := &Facade{Store: s}
	r, revision, err := f.ExportReport(context.Background(), 1, "project", "run", false)
	if err != nil || revision != 7 {
		t.Fatal(err, revision)
	}
	if strings.Contains(r.Markdown, "内存安全专项覆盖") || !strings.Contains(r.Markdown, "原始漏洞") || strings.Contains(r.Filename, "草稿") {
		t.Fatal("incorrect historical export", r)
	}
	preamble, _, found := strings.Cut(r.Markdown, "## 1. 固件基本信息")
	if !found || strings.Contains(preamble, "阶段报告") || strings.Contains(preamble, "待处理工作") || strings.Contains(preamble, c.Review.Limitations) {
		t.Fatal("historical export retained the stage preamble")
	}
	if s.run.Revision != 7 || string(s.run.Analysis) != string(analysis) || !strings.Contains(s.run.Report, "内存安全专项覆盖") || !strings.Contains(s.run.Report, "阶段报告") {
		t.Fatal("read-only presentation rewrote audit")
	}
}

func TestReportExportRejectsConcurrentRevisionAndLabelsUnfinishedDraft(t *testing.T) {
	s := &reportSnapshotStore{run: Run{ImageID: "image", Revision: 7, Report: "old"}, changeRevision: true}
	f := &Facade{Store: s}
	if _, _, err := f.ExportReport(context.Background(), 1, "project", "run", false); !errors.Is(err, ErrConflict) {
		t.Fatal("mixed revisions admitted", err)
	}
	s.run.Report, s.changeRevision, s.reads = "", false, 0
	if _, _, err := f.ExportReport(context.Background(), 1, "project", "run", false); !errors.Is(err, ErrConflict) {
		t.Fatal("unfinished final admitted", err)
	}
	r, _, err := f.ExportReport(context.Background(), 1, "project", "run", true)
	if err != nil || !strings.HasSuffix(r.Filename, "-草稿.md") || !strings.Contains(r.Markdown, "未完成审计") {
		t.Fatal("draft mislabeled", err)
	}
}
