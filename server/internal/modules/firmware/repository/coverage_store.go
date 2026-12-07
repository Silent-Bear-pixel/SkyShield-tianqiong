package repository

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"gorm.io/gorm"
)

func coverageForRun(tx *gorm.DB, run app.Run) (app.AuditCoverage, error) {
	c := app.Coverage(run.Analysis)
	if c.Version != 0 {
		return c, nil
	}
	c = app.NewCoverage()
	// Replayed evidence predates protocol/memory discovery. Refresh it on the
	// next explicit start, even if an old triage result closes the first page.
	c.MemoryDiscoveryVersion = 0
	for _, surface := range app.MemorySurfaces {
		if review, ok := app.MemoryReviews(run.Analysis)[surface.ID]; ok && review.Status == "blocked" {
			c.MemoryRecheck = append(c.MemoryRecheck, surface.ID)
		}
	}
	// Resume old runs from original evidence; do not make the model rediscover
	// extraction roots or discard earlier findings. Stream payloads one at a time.
	rows, err := tx.Table("firmware_evidence").Where("run_id=?", run.ID).Order("created_at,id").Rows()
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var e app.Evidence
		if err = tx.ScanRows(rows, &e); err != nil {
			return c, err
		}
		c.Observe(e)
	}
	return c, rows.Err()
}
func saveCoverage(tx *gorm.DB, run string, c app.AuditCoverage) error {
	raw, err := json.Marshal(map[string]any{"auditCoverage": c})
	if err != nil {
		return err
	}
	if len(raw) > 16<<20 {
		return fmt.Errorf("固件审计清单超过存储容量；未丢弃待办，也未标记完成")
	}
	return tx.Exec(`UPDATE firmware_run SET analysis=COALESCE(analysis,'{}'::jsonb)||?::jsonb,report='',report_name='',revision=revision+1 WHERE id=?`, string(raw), run).Error
}
func (s *Store) EnsureCoverage(ctx context.Context, t airuntime.TaskExecution) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		b, err := binding(tx, t, true)
		if err != nil {
			return err
		}
		if existing := app.Coverage(b.Run.Analysis); existing.Version != 0 {
			// An explicit new analysis request must not terminate immediately on
			// the previous reply's report. Keep reviewed work, reopen final review.
			upgraded := existing.UpgradeMemoryDiscovery()
			if upgraded || existing.Review != nil {
				existing.Review = nil
				return saveCoverage(tx, b.Run.ID, existing)
			}
			return nil
		}
		c, err := coverageForRun(tx, b.Run)
		if err != nil {
			return err
		}
		c.UpgradeMemoryDiscovery()
		return saveCoverage(tx, b.Run.ID, c)
	})
}
func (s *Store) SaveCoverage(ctx context.Context, t airuntime.TaskExecution, in app.CoverageUpdate) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		b, err := binding(tx, t, true)
		if err != nil {
			return err
		}
		if len(in.EvidenceIDs) == 0 || len(in.EvidenceIDs) > 20 {
			return app.ErrInvalid
		}
		if _, err = evidenceIDs(tx, b.Run.ID, in.EvidenceIDs); err != nil {
			return err
		}
		var evidence []app.Evidence
		if err = tx.Table("firmware_evidence").Where("run_id=? AND id IN ?", b.Run.ID, in.EvidenceIDs).Find(&evidence).Error; err != nil {
			return err
		}
		c, err := coverageForRun(tx, b.Run)
		if err != nil {
			return err
		}
		if err = c.Apply(in, evidence, b.Run.Revision+1); err != nil {
			return err
		}
		return saveCoverage(tx, b.Run.ID, c)
	})
}
