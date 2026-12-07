package repository

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"gorm.io/gorm"
)

const runColumns = `r.id::text,r.project_id::text,r.image_id::text,r.task_id,t.status,t.queued,t.goal,t.error_message,r.baseline_version,r.revision,r.analysis,r.report,r.report_name,r.created_at`

func (s *Store) CreateRun(ctx context.Context, user int, id string, in app.CreateRun) (*app.Run, error) {
	var out app.Run
	e := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		p, e := project(tx, user, id, true, true)
		if e != nil {
			return e
		}
		var deleted bool
		if e = tx.Raw(`SELECT EXISTS(SELECT 1 FROM firmware_deletion WHERE project_id=? AND request_id=? AND kind='run')`, id, in.RequestID).Scan(&deleted).Error; e != nil {
			return e
		}
		if deleted {
			return app.ErrDeleted
		}
		raw, _ := json.Marshal(in)
		hash := fmt.Sprintf("%x", sha256.Sum256(raw))
		var old struct{ ID, RequestHash string }
		if e = tx.Raw(`SELECT id::text,request_hash FROM firmware_run WHERE project_id=? AND request_id=?`, id, in.RequestID).Scan(&old).Error; e != nil {
			return e
		}
		if old.ID != "" {
			if old.RequestHash != hash {
				return app.ErrConflict
			}
			return tx.Raw(`SELECT `+runColumns+` FROM firmware_run r JOIN ai_task t ON t.id=r.task_id WHERE r.id=?`, old.ID).Scan(&out).Error
		}
		var image app.Image
		if e = tx.Table("firmware_image").Where("project_id=? AND id=?", id, in.ImageID).Take(&image).Error; e != nil {
			return app.ErrNotFound
		}
		coverage := false
		name := []rune(p.DisplayName)
		if len(name) > 180 {
			name = name[:180]
		}
		task, e := s.CreateTask(ctx, tx, aiapp.CreateTaskInput{UserID: user, Name: string(name) + " · 固件安全", Description: fmt.Sprintf("静态固件安全与合规分析。固件 %s，SHA256 %s。基线 %s。只读分析，不执行目标或 PoC。", image.DisplayName, image.SHA256, app.BaselineVersion), Goal: in.Goal, AssetIDs: []int64{p.AssetID}, LLMProfileIDs: in.LLMProfileIDs, WorkerCount: 3, MaxTurns: 0, TimeoutSeconds: 0, CoverageEnabled: &coverage, SeedFirstIntent: true})
		if e != nil {
			return e
		}
		if e = tx.Exec(`UPDATE ai_task SET workbench_kind='firmware_audit' WHERE id=?`, task.ID).Error; e != nil {
			return e
		}
		run := uuid.NewString()
		if e = tx.Exec(`INSERT INTO firmware_run(id,project_id,image_id,task_id,request_id,request_hash,baseline_version,chat_enabled) VALUES(?,?,?,?,?,?,?,?)`, run, id, image.ID, task.ID, in.RequestID, hash, app.BaselineVersion, in.Conversation).Error; e != nil {
			return e
		}
		return tx.Raw(`SELECT `+runColumns+` FROM firmware_run r JOIN ai_task t ON t.id=r.task_id WHERE r.id=?`, run).Scan(&out).Error
	})
	return &out, e
}
func (s *Store) GetRun(ctx context.Context, user int, p, id string) (*app.Run, error) {
	if _, e := s.GetProject(ctx, user, p, false); e != nil {
		return nil, e
	}
	var out app.Run
	e := s.DB.WithContext(ctx).Raw(`SELECT `+runColumns+` FROM firmware_run r JOIN ai_task t ON t.id=r.task_id AND t.deleted_at IS NULL WHERE r.project_id=? AND r.id=?`, p, id).Scan(&out).Error
	if e != nil {
		return nil, e
	}
	if out.ID == "" {
		return nil, app.ErrNotFound
	}
	return &out, nil
}
func (s *Store) Runs(ctx context.Context, user int, p string, page, size int) ([]app.Run, int64, error) {
	if _, e := s.GetProject(ctx, user, p, false); e != nil {
		return nil, 0, e
	}
	out := []app.Run{}
	var total int64
	base := ` FROM firmware_run r JOIN ai_task t ON t.id=r.task_id AND t.deleted_at IS NULL WHERE r.project_id=?`
	if e := s.DB.WithContext(ctx).Raw(`SELECT count(*)`+base, p).Scan(&total).Error; e != nil {
		return nil, 0, e
	}
	e := s.DB.WithContext(ctx).Raw(`SELECT `+runColumns+base+` ORDER BY r.created_at DESC,r.id LIMIT ? OFFSET ?`, p, size, (page-1)*size).Scan(&out).Error
	return out, total, e
}
func (s *Store) Binding(ctx context.Context, t airuntime.TaskExecution) (app.Binding, error) {
	return binding(s.DB.WithContext(ctx), t, false)
}
func binding(tx *gorm.DB, t airuntime.TaskExecution, lock bool) (app.Binding, error) {
	var out app.Binding
	var id string
	e := tx.Raw(`SELECT p.id::text`+projectJoin+` JOIN firmware_run r ON r.project_id=p.id JOIN ai_task t ON t.id=r.task_id AND t.tenant_id=p.tenant_id AND t.owner_user_id=p.owner_user_id WHERE `+projectWhere+` AND t.id=? AND t.deleted_at IS NULL AND t.workbench_kind='firmware_audit' AND m.role IN('admin','analyst') AND tianqiong_ai.task_run_live(t.id,t.owner_user_id,?::uuid)`, t.TenantID, t.UserID, t.ID, t.RunID).Scan(&id).Error
	if e != nil {
		return out, e
	}
	if id == "" {
		return out, app.ErrNotFound
	}
	p, e := project(tx, t.UserID, id, true, lock)
	if e != nil {
		return out, e
	}
	out.Project = *p
	suffix := ""
	if lock {
		suffix = " FOR SHARE OF t FOR UPDATE OF r"
	}
	e = tx.Raw(`SELECT `+runColumns+` FROM firmware_run r JOIN ai_task t ON t.id=r.task_id WHERE r.project_id=? AND t.id=? AND t.deleted_at IS NULL AND tianqiong_ai.task_run_live(t.id,t.owner_user_id,?::uuid)`+suffix, id, t.ID, t.RunID).Scan(&out.Run).Error
	if e != nil {
		return out, e
	}
	if out.Run.ID == "" {
		return out, app.ErrNotFound
	}
	// Baseline IDs remain compatible. New coverage is added only on execution;
	// deployment never rewrites historical evidence or reports.
	if out.Run.BaselineVersion != app.BaselineVersion && out.Run.BaselineVersion != "iot-static-1.0" && out.Run.BaselineVersion != "iot-static-1.1" {
		return out, fmt.Errorf("固件基线版本不匹配")
	}
	e = tx.Table("firmware_image").Where("project_id=? AND id=?", id, out.Run.ImageID).Take(&out.Image).Error
	return out, e
}

const chatJoin = projectJoin + ` JOIN firmware_run r ON r.project_id=p.id JOIN ai_task t ON t.id=r.task_id AND t.tenant_id=p.tenant_id AND t.owner_user_id=p.owner_user_id `
const chatWhere = projectWhere + ` AND t.deleted_at IS NULL AND r.chat_enabled AND r.chat_deleted_at IS NULL AND t.workbench_kind='firmware_audit' `
const chatColumns = `t.id,p.id::text AS project_id,r.id::text AS run_id,t.name AS display_name,t.active_llm_profile_id::text AS llm_profile_id,t.pinned_at,t.created_at,t.updated_at,EXISTS(SELECT 1 FROM ai_task_main_chat_run c WHERE c.task_id=t.id AND c.status='running' AND c.lease_until>clock_timestamp()) AS running`

func (s *Store) Conversations(ctx context.Context, user int, before int64) ([]app.Conversation, error) {
	out := []app.Conversation{}
	e := s.DB.WithContext(ctx).Raw(`SELECT `+chatColumns+chatJoin+` WHERE `+chatWhere+` AND (?=0 OR t.id<?) ORDER BY t.id DESC LIMIT 51`, assets.DefaultTenantID, user, before, before).Scan(&out).Error
	return out, e
}
func (s *Store) Conversation(ctx context.Context, user int, id int64) (*app.Conversation, error) {
	var out app.Conversation
	e := s.DB.WithContext(ctx).Raw(`SELECT `+chatColumns+chatJoin+` WHERE `+chatWhere+` AND t.id=?`, assets.DefaultTenantID, user, id).Scan(&out).Error
	if e != nil {
		return nil, e
	}
	if out.ID == 0 {
		return nil, app.ErrNotFound
	}
	return &out, nil
}
func (s *Store) DeleteConversation(ctx context.Context, user int, id int64) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var p string
		if e := tx.Raw(`SELECT p.id::text`+chatJoin+` WHERE `+projectWhere+` AND r.chat_enabled AND t.id=?`, assets.DefaultTenantID, user, id).Scan(&p).Error; e != nil {
			return e
		}
		if p == "" {
			return app.ErrNotFound
		}
		if _, e := project(tx, user, p, true, true); e != nil {
			return e
		}
		var task int64
		if e := tx.Raw(`SELECT id FROM ai_task WHERE id=? AND deleted_at IS NULL FOR UPDATE`, id).Scan(&task).Error; e != nil {
			return e
		}
		if task == 0 {
			return app.ErrNotFound
		}
		if e := tx.Exec(`UPDATE firmware_run SET chat_deleted_at=COALESCE(chat_deleted_at,clock_timestamp()) WHERE task_id=?`, id).Error; e != nil {
			return e
		}
		return tx.Exec(`UPDATE ai_task_main_chat_run SET status='stopping' WHERE task_id=? AND status='running'`, id).Error
	})
}
