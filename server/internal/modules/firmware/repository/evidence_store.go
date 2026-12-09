package repository

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"gorm.io/gorm"
)

func (s *Store) SaveEvidence(ctx context.Context, t airuntime.TaskExecution, in app.Evidence) (app.Evidence, error) {
	in.ID = uuid.NewString()
	e := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		b, e := binding(tx, t, true)
		if e != nil {
			return e
		}
		in.RunID = b.Run.ID
		coverage, err := coverageForRun(tx, b.Run)
		if err != nil {
			return err
		}
		if e = tx.Exec(`INSERT INTO firmware_evidence(id,run_id,tool,status,target_sha256,sha256,payload) VALUES(?,?,?,?,?,?,?)`, in.ID, in.RunID, in.Tool, in.Status, in.TargetSHA256, in.SHA256, []byte(in.Payload)).Error; e != nil {
			return e
		}
		coverage.Observe(in)
		return saveCoverage(tx, in.RunID, coverage)
	})
	return in, e
}
func (s *Store) Evidence(ctx context.Context, user int, p, run, id string) (app.Evidence, error) {
	var out app.Evidence
	if _, e := s.GetRun(ctx, user, p, run); e != nil {
		return out, e
	}
	e := s.DB.WithContext(ctx).Table("firmware_evidence").Where("run_id=? AND id=?", run, id).Take(&out).Error
	if e == gorm.ErrRecordNotFound {
		e = app.ErrNotFound
	}
	return out, e
}
func (s *Store) EvidenceList(ctx context.Context, user int, p, run string, page, size int) ([]app.Evidence, int64, error) {
	if _, e := s.GetRun(ctx, user, p, run); e != nil {
		return nil, 0, e
	}
	out := []app.Evidence{}
	var count int64
	q := s.DB.WithContext(ctx).Table("firmware_evidence").Where("run_id=?", run)
	if e := q.Count(&count).Error; e != nil {
		return nil, 0, e
	}
	e := q.Select("id,run_id,tool,status,target_sha256,sha256,created_at").Order("created_at,id").Limit(size).Offset((page - 1) * size).Find(&out).Error
	return out, count, e
}
func evidenceIDs(tx *gorm.DB, run string, ids []string) ([]app.Evidence, error) {
	out := []app.Evidence{}
	seen := map[string]bool{}
	for _, id := range ids {
		if !app.ValidID(id) {
			return nil, app.ErrInvalid
		}
		seen[id] = true
	}
	if len(ids) == 0 {
		return out, nil
	}
	if e := tx.Table("firmware_evidence").Select("id,run_id,tool,status,target_sha256,sha256,created_at").Where("run_id=? AND id IN ?", run, ids).Find(&out).Error; e != nil {
		return nil, e
	}
	if len(out) != len(seen) {
		return nil, fmt.Errorf("必须引用当前任务保存的证据 ID")
	}
	return out, nil
}
func (s *Store) EvidenceForExecution(ctx context.Context, t airuntime.TaskExecution, ids []string) ([]app.Evidence, error) {
	b, e := s.Binding(ctx, t)
	if e != nil {
		return nil, e
	}
	return evidenceIDs(s.DB.WithContext(ctx), b.Run.ID, ids)
}
func (s *Store) Checks(ctx context.Context, user int, p, run string) ([]app.CheckResult, error) {
	if _, e := s.GetRun(ctx, user, p, run); e != nil {
		return nil, e
	}
	var rows []struct {
		CheckID, Status, Reason string
		EvidenceIDs             json.RawMessage
	}
	out := []app.CheckResult{}
	e := s.DB.WithContext(ctx).Table("firmware_check").Where("run_id=?", run).Order("check_id").Find(&rows).Error
	for _, r := range rows {
		ids := []string{}
		if err := json.Unmarshal(r.EvidenceIDs, &ids); err != nil {
			return nil, err
		}
		out = append(out, app.CheckResult{CheckID: r.CheckID, Status: r.Status, Reason: r.Reason, EvidenceIDs: ids})
	}
	return out, e
}
func (s *Store) SaveCheck(ctx context.Context, t airuntime.TaskExecution, c app.CheckResult) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		b, e := binding(tx, t, true)
		if e != nil {
			return e
		}
		if _, e = evidenceIDs(tx, b.Run.ID, c.EvidenceIDs); e != nil {
			return e
		}
		if c.EvidenceIDs == nil {
			c.EvidenceIDs = []string{}
		}
		raw, _ := json.Marshal(c.EvidenceIDs)
		if e = tx.Exec(`INSERT INTO firmware_check(run_id,check_id,status,reason,evidence_ids) VALUES(?,?,?,?,?::jsonb) ON CONFLICT(run_id,check_id) DO UPDATE SET status=EXCLUDED.status,reason=EXCLUDED.reason,evidence_ids=EXCLUDED.evidence_ids,updated_at=clock_timestamp()`, b.Run.ID, c.CheckID, c.Status, c.Reason, string(raw)).Error; e != nil {
			return e
		}
		return tx.Exec(`UPDATE firmware_run SET report='',report_name='',revision=revision+1 WHERE id=?`, b.Run.ID).Error
	})
}
func (s *Store) Findings(ctx context.Context, user int, p, run string) ([]app.Finding, error) {
	binding, e := s.GetRun(ctx, user, p, run)
	if e != nil {
		return nil, e
	}
	var rows []struct {
		ID                    string
		Data                  json.RawMessage
		Report                string
		EvidenceVersion       int64
		ReportEvidenceVersion int64
	}
	out := []app.Finding{}
	// The AI task detail reads these same report fields. Join by the recorded
	// finding ID and the authorized run's task; titles are not unique identities.
	e = s.DB.WithContext(ctx).Table("firmware_finding AS f").
		Select("f.id,f.data,COALESCE(a.report,'') AS report,COALESCE(a.evidence_version,0) AS evidence_version,COALESCE(a.report_evidence_version,0) AS report_evidence_version").
		Joins("LEFT JOIN tianqiong_ai.findings AS a ON a.id=f.graph_finding_id AND a.task_id=?", binding.TaskID).
		Where("f.run_id=?", run).Order("f.created_at,f.id").Find(&rows).Error
	if e != nil {
		return nil, e
	}
	for _, r := range rows {
		var f app.Finding
		if err := json.Unmarshal(r.Data, &f); err != nil {
			return nil, err
		}
		f.ID = r.ID
		if r.Report != "" {
			f.TaskReport = &app.FindingReport{Markdown: r.Report, EvidenceVersion: r.EvidenceVersion, ReportEvidenceVersion: r.ReportEvidenceVersion}
		}
		out = append(out, f)
	}
	return out, e
}
func (s *Store) SaveAnalysis(ctx context.Context, t airuntime.TaskExecution, a app.Analysis) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		b, e := binding(tx, t, true)
		if e != nil {
			return e
		}
		if len(a.EvidenceIDs) == 0 {
			return fmt.Errorf("画像必须引用实际工具证据；未确定字段写未知")
		}
		if _, e = evidenceIDs(tx, b.Run.ID, a.EvidenceIDs); e != nil {
			return e
		}
		raw, e := json.Marshal(a)
		if e != nil {
			return e
		}
		if len(raw) > 128<<10 {
			return app.ErrInvalid
		}
		// Updating the profile must not erase independently saved coverage.
		return tx.Exec(`UPDATE firmware_run SET analysis=COALESCE(analysis,'{}'::jsonb) || ?::jsonb,report='',report_name='',revision=revision+1 WHERE id=?`, string(raw), b.Run.ID).Error
	})
}
func (s *Store) SaveMemoryReview(ctx context.Context, t airuntime.TaskExecution, review app.MemoryReview) error {
	if err := review.Validate(); err != nil {
		return err
	}
	if review.Traces == nil {
		review.Traces = []app.MemoryTrace{}
	}
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		b, err := binding(tx, t, true)
		if err != nil {
			return err
		}
		evidence, err := evidenceIDs(tx, b.Run.ID, review.EvidenceIDs)
		if err != nil {
			return err
		}
		if err = review.ValidateEvidence(evidence); err != nil {
			return err
		}
		reviews := app.MemoryReviews(b.Run.Analysis)
		reviews[review.SurfaceID] = review
		raw, err := json.Marshal(map[string]any{"memorySafety": reviews})
		if err != nil {
			return err
		}
		if len(raw) > 1<<20 {
			return app.ErrInvalid
		}
		coverage := app.Coverage(b.Run.Analysis)
		if len(coverage.MemoryRecheck) > 0 {
			pending := []string{}
			for _, id := range coverage.MemoryRecheck {
				if id != review.SurfaceID {
					pending = append(pending, id)
				}
			}
			coverage.MemoryRecheck = pending
			raw, err = json.Marshal(map[string]any{"memorySafety": reviews, "auditCoverage": coverage})
			if err != nil {
				return err
			}
		}
		return tx.Exec(`UPDATE firmware_run SET analysis=COALESCE(analysis,'{}'::jsonb) || ?::jsonb,report='',report_name='',revision=revision+1 WHERE id=?`, string(raw), b.Run.ID).Error
	})
}
func (s *Store) SaveReport(ctx context.Context, t airuntime.TaskExecution, revision int64, name, markdown string) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		b, e := binding(tx, t, true)
		if e != nil {
			return e
		}
		if b.Run.Revision != revision {
			return fmt.Errorf("报告生成期间证据已更新，请重新生成报告")
		}
		return tx.Exec(`UPDATE firmware_run SET report=?,report_name=? WHERE id=?`, markdown, name, b.Run.ID).Error
	})
}
