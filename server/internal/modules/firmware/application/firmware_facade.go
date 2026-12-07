package application

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
)

type Facade struct {
	Cleanup *DeletionController
	Store   Store
	Storage Storage
	Runner  Runner
	PDF     ReportPDFRenderer
}

func (f *Facade) CreateProject(ctx context.Context, user int, in CreateProject) (*Project, error) {
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if user <= 0 || in.OrganizationID <= 0 || in.DisplayName == "" || !ValidText(in.DisplayName, 200) || !ValidText(in.Description, 8000) {
		return nil, ErrInvalid
	}
	return f.Store.CreateProject(ctx, user, in)
}
func (f *Facade) Upload(ctx context.Context, user int, project, name string, r io.Reader) (*Image, error) {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	if !ValidID(project) || strings.TrimSpace(name) == "" || !ValidText(name, 200) {
		return nil, ErrInvalid
	}
	if f.Cleanup != nil {
		release := f.Cleanup.BeginUpload(project)
		defer release()
	}
	if _, e := f.Store.GetProject(ctx, user, project, true); e != nil {
		return nil, e
	}
	image, e := f.Storage.Put(ctx, project, r)
	if e != nil {
		return nil, e
	}
	image.DisplayName = name
	image.ProjectID = project
	saved, e := f.Store.SaveImage(ctx, user, image)
	if e != nil || saved.StorageKey != image.StorageKey {
		_ = f.Storage.Remove(image.StorageKey)
	}
	return saved, e
}
func (f *Facade) CreateRun(ctx context.Context, user int, project string, in CreateRun) (*Run, error) {
	in.Goal = strings.TrimSpace(in.Goal)
	if !ValidID(project) || !ValidID(in.ImageID) || !ValidID(in.RequestID) || in.Goal == "" || !ValidText(in.Goal, 16000) || len(in.LLMProfileIDs) > 8 {
		return nil, ErrInvalid
	}
	seen := map[string]bool{}
	for _, id := range in.LLMProfileIDs {
		if !ValidID(id) || seen[id] {
			return nil, ErrInvalid
		}
		seen[id] = true
	}
	return f.Store.CreateRun(ctx, user, project, in)
}
func (f *Facade) Execute(ctx context.Context, t airuntime.TaskExecution, in ToolRequest) (Evidence, error) {
	b, e := f.Store.Binding(ctx, t)
	if e != nil {
		return Evidence{}, e
	}
	out, e := f.Runner.Execute(ctx, b, in)
	if e != nil {
		return Evidence{}, e
	}
	if len(out.Payload) > 8<<20 || !json.Valid(out.Payload) {
		return Evidence{}, fmt.Errorf("工具结果超过证据容量或不是有效 JSON，未保存为成功证据")
	}
	out.RunID = b.Run.ID
	out.Request = &in
	// Record the admitted request even when the parser failed before producing
	// its usual envelope. Recovery and later review must retain that provenance.
	var payload map[string]json.RawMessage
	if json.Unmarshal(out.Payload, &payload) != nil || payload == nil {
		return Evidence{}, ErrInvalid
	}
	payload["request"], _ = json.Marshal(in)
	if in.Operation == "triage" {
		normalizeTriageIDs(payload)
	}
	out.Payload, e = json.Marshal(payload)
	if e != nil || len(out.Payload) > 8<<20 {
		return Evidence{}, fmt.Errorf("工具证据容量超限")
	}
	out.SHA256 = fmt.Sprintf("%x", sha256.Sum256(out.Payload))
	return f.Store.SaveEvidence(ctx, t, out)
}
func (f *Facade) Check(ctx context.Context, t airuntime.TaskExecution, c CheckResult) error {
	if e := c.Validate(); e != nil {
		return e
	}
	evidence, e := f.Store.EvidenceForExecution(ctx, t, c.EvidenceIDs)
	if e != nil {
		return e
	}
	for _, v := range evidence {
		if oneOf(c.Status, "pass", "fail") && !oneOf(v.Status, "complete", "partial") {
			return fmt.Errorf("失败或不可用的工具结果不能支持通过/不通过结论")
		}
	}
	return f.Store.SaveCheck(ctx, t, c)
}
func (f *Facade) Report(ctx context.Context, t airuntime.TaskExecution) (Report, error) {
	b, e := f.Store.Binding(ctx, t)
	if e != nil {
		return Report{}, e
	}
	checks, e := f.Store.Checks(ctx, t.UserID, b.Project.ID, b.Run.ID)
	if e != nil {
		return Report{}, e
	}
	c := Coverage(b.Run.Analysis)
	partial := c.Review != nil && c.Review.Mode == "partial"
	if !partial {
		if len(checks) != len(Baseline) {
			return Report{}, fmt.Errorf("尚有 %d 个检查项未评估；缺少材料的检查项请保存 unknown 和具体原因", len(Baseline)-len(checks))
		}
		if e = ValidateMemoryCompletion(b.Run.Analysis, checks); e != nil {
			return Report{}, e
		}
	}
	if e = c.ValidateReport(b.Run.Revision); e != nil {
		return Report{}, e
	}
	findings, e := f.Store.Findings(ctx, t.UserID, b.Project.ID, b.Run.ID)
	if e != nil {
		return Report{}, e
	}
	evidence, _, e := f.Store.EvidenceList(ctx, t.UserID, b.Project.ID, b.Run.ID, 1, 1000000)
	if e != nil {
		return Report{}, e
	}
	report := RenderReport(b, checks, findings, evidence)
	if e = f.Store.SaveReport(ctx, t, b.Run.Revision, report.Filename, report.Markdown); e != nil {
		return Report{}, e
	}
	return report, nil
}

// PartialReport is an explicit, revision-bound checkpoint. It keeps every
// pending item, check and finding unchanged and never satisfies goal completion.
func (f *Facade) PartialReport(ctx context.Context, t airuntime.TaskExecution, reason string) (Report, error) {
	if strings.TrimSpace(reason) == "" || !ValidText(reason, 8000) {
		return Report{}, fmt.Errorf("阶段报告必须说明真实未完成原因 reason")
	}
	b, err := f.Store.Binding(ctx, t)
	if err != nil {
		return Report{}, err
	}
	evidence, _, err := f.Store.EvidenceList(ctx, t.UserID, b.Project.ID, b.Run.ID, 1, 20)
	if err != nil {
		return Report{}, err
	}
	if len(evidence) == 0 {
		return Report{}, fmt.Errorf("尚无持久化分析证据，不能生成阶段报告")
	}
	ids := make([]string, 0, len(evidence))
	for _, e := range evidence {
		ids = append(ids, e.ID)
	}
	if err = f.Store.SaveCoverage(ctx, t, CoverageUpdate{Action: "finalize", Mode: "partial",
		Summary:     "基于当前已保存的证据、检查和发现交付阶段结果；未完成项保留以供续跑。",
		Limitations: reason, EvidenceIDs: ids}); err != nil {
		return Report{}, err
	}
	return f.Report(ctx, t)
}
