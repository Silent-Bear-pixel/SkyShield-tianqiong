package infrastructure

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

type checkpointPolicyStore struct {
	memoryPolicyStore
	binding app.Binding
	saved   int
}

func (s *checkpointPolicyStore) Binding(context.Context, airuntime.TaskExecution) (app.Binding, error) {
	return s.binding, nil
}
func (s *checkpointPolicyStore) EvidenceList(context.Context, int, string, string, int, int) ([]app.Evidence, int64, error) {
	return []app.Evidence{{ID: "e", Tool: "inventory", Status: "partial"}}, 1, nil
}
func (s *checkpointPolicyStore) Findings(context.Context, int, string, string) ([]app.Finding, error) {
	return []app.Finding{{Name: "已保存的风险"}}, nil
}
func (s *checkpointPolicyStore) SaveCoverage(_ context.Context, _ airuntime.TaskExecution, in app.CoverageUpdate) error {
	c := app.Coverage(s.binding.Run.Analysis)
	if err := c.Apply(in, []app.Evidence{{ID: "e"}}, s.binding.Run.Revision+1); err != nil {
		return err
	}
	s.binding.Run.Analysis, _ = json.Marshal(map[string]any{"auditCoverage": c})
	s.binding.Run.Revision++
	s.binding.Run.Report = ""
	return nil
}
func (s *checkpointPolicyStore) SaveReport(_ context.Context, _ airuntime.TaskExecution, _ int64, name, report string) error {
	s.binding.Run.Report, s.binding.Run.ReportName = report, name
	s.saved++
	return nil
}

func TestCoverageContinuationTracksPersistedProgressAndSettlesWithPartialReport(t *testing.T) {
	c := app.NewCoverage()
	raw, _ := json.Marshal(map[string]any{"auditCoverage": c})
	store := &checkpointPolicyStore{binding: app.Binding{Run: app.Run{Analysis: raw, Revision: 178}}}
	p := &Policy{app: &app.Facade{Store: store}, admitted: true, audit: true}
	// Progress is also durable across workers/resumes; a local tool counter
	// remaining zero must not terminate an advancing run.
	for range 6 {
		store.binding.Run.Revision++
		next, err := p.ChatContinuation(t.Context())
		if err != nil || !strings.Contains(next, "triage") || store.saved != 0 {
			t.Fatal("persisted progress mistaken for a stall", next, err)
		}
	}
	for i := 0; i < 3; i++ {
		next, err := p.ChatContinuation(t.Context())
		if err != nil || (i < 2 && next == "") || (i == 2 && next != "") {
			t.Fatal("repeated stop attempts lost their answer instead of delivering existing results", i, err)
		}
	}
	report, err := p.ChatResult(t.Context())
	if err != nil || !strings.Contains(report, "阶段结果记录（尚未最终复核）") || !strings.Contains(report, "已保存的风险") || len(app.Coverage(store.binding.Run.Analysis).Pending()) != 1 {
		t.Fatal("checkpoint lost evidence/findings/pending work", err)
	}
	if app.Coverage(store.binding.Run.Analysis).ValidateCompletion(store.binding.Run.Revision) == nil {
		t.Fatal("partial report proved the audit goal")
	}
	if next, err := p.ChatContinuation(t.Context()); next != "" || err != nil || store.saved != 1 {
		t.Fatal("partial report triggered another continuation", err)
	}
}

type coveragePolicyStore struct {
	memoryPolicyStore
	binding app.Binding
}

func (s coveragePolicyStore) Binding(context.Context, airuntime.TaskExecution) (app.Binding, error) {
	return s.binding, nil
}

func TestCoverageRefreshesAfterCompactionAndDoesNotFinishForReportAlone(t *testing.T) {
	c := app.NewCoverage()
	raw, _ := json.Marshal(map[string]any{"auditCoverage": c})
	b := app.Binding{Run: app.Run{Analysis: raw, Report: "old report", Revision: 12}}
	p := &Policy{app: &app.Facade{Store: coveragePolicyStore{binding: b}}, audit: true, admitted: true}
	turn, err := p.ChatTurn(context.Background())
	if err != nil || !strings.Contains(turn.Instruction, "triage") || !strings.Contains(turn.Instruction, "pendingMemory") || !strings.Contains(turn.Instruction, "wifi") || !strings.Contains(turn.Instruction, "web") {
		t.Fatal(turn, err)
	}
	next, err := p.ChatContinuation(context.Background())
	if err != nil || !strings.Contains(next, "firmware_coverage") {
		t.Fatal("report alone ended pending analysis", next, err)
	}
}

func TestAnalyzeResultDistinguishesQueryAndEvidencePagination(t *testing.T) {
	r, err := analyzeResult(app.Evidence{ID: "e", Payload: json.RawMessage(`{"result":{"functions":[{"name":"f"}],"hasMore":true,"nextOffset":40}}`)})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	for _, want := range []string{"evidenceHasMore", "nextOffset", "functions"} {
		if !strings.Contains(string(raw), want) {
			t.Fatal(string(raw))
		}
	}
	if strings.Contains(string(raw), "preview") {
		t.Fatal("small structural result was reduced to a preview")
	}
}
