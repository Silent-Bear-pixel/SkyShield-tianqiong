package repository

import (
	"context"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
	"gorm.io/gorm"
	"strings"
)

func liveTask(tx *gorm.DB, user int, p string, id int64, execution string) error {
	var task int64
	q := tx.Raw(`SELECT t.id FROM ai_task t JOIN intranet_run r ON r.task_id=t.id WHERE r.project_id=? AND t.id=? AND t.owner_user_id=? AND t.tenant_id=? AND t.workbench_kind='internal_pentest' AND t.deleted_at IS NULL AND tianqiong_ai.task_run_live(t.id,t.owner_user_id,?::uuid) FOR SHARE OF t`, p, id, user, assets.DefaultTenantID, execution).Scan(&task)
	if q.Error != nil {
		return q.Error
	}
	if task == 0 {
		return app.ErrNotFound
	}
	return nil
}

const runColumns = `r.id::text,r.project_id::text,r.task_id,t.status,t.goal,r.report,r.created_at`

func (s *Store) CreateRun(ctx context.Context, user int, id string, in app.CreateRun) (*app.Run, error) {
	var out app.Run
	e := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		p, e := project(tx, user, id, true, true)
		if e != nil {
			return e
		}
		hash := digest(in)
		var old struct{ ID, RequestHash string }
		if e = tx.Raw(`SELECT id::text,request_hash FROM intranet_run WHERE project_id=? AND request_id=?`, id, in.RequestID).Scan(&old).Error; e != nil {
			return e
		}
		if old.ID != "" {
			if old.RequestHash != hash {
				return app.ErrConflict
			}
			return tx.Raw(`SELECT `+runColumns+` FROM intranet_run r JOIN ai_task t ON t.id=r.task_id WHERE r.id=?`, old.ID).Scan(&out).Error
		}
		goal := []rune(in.Goal)
		title := string(goal[:min(len(goal), 80)])
		task, e := s.CreateTask(ctx, tx, aiapp.CreateTaskInput{UserID: user, Name: title + " · 内网渗透", Description: "组织：" + p.OrganizationName + "；内网项目：" + p.DisplayName + "；范围：" + strings.Join(p.Networks(), ", "), Goal: in.Goal, AssetIDs: []int64{p.AssetID}, LLMProfileIDs: in.LLMProfileIDs, WorkerCount: 3, MaxTurns: 80, TimeoutSeconds: 3600, StartImmediately: false, SeedFirstIntent: true})
		if e != nil {
			return e
		}
		if e = tx.Exec(`UPDATE ai_task SET workbench_kind='internal_pentest' WHERE id=?`, task.ID).Error; e != nil {
			return e
		}
		run := uuid.NewString()
		if e = tx.Exec(`INSERT INTO intranet_run(id,project_id,task_id,request_id,request_hash,chat_enabled) VALUES(?,?,?,?,?,?)`, run, id, task.ID, in.RequestID, hash, in.Conversation).Error; e != nil {
			return e
		}
		return tx.Raw(`SELECT `+runColumns+` FROM intranet_run r JOIN ai_task t ON t.id=r.task_id WHERE r.id=?`, run).Scan(&out).Error
	})
	return &out, e
}
func (s *Store) Runs(ctx context.Context, user int, id string) ([]app.Run, error) {
	if _, e := s.GetProject(ctx, user, id, false); e != nil {
		return nil, e
	}
	out := []app.Run{}
	e := s.DB.WithContext(ctx).Raw(`SELECT `+runColumns+` FROM intranet_run r JOIN ai_task t ON t.id=r.task_id AND t.deleted_at IS NULL WHERE r.project_id=? ORDER BY r.created_at DESC LIMIT 100`, id).Scan(&out).Error
	return out, e
}

const chatJoin = projectJoin + ` JOIN intranet_run r ON r.project_id=p.id JOIN ai_task t ON t.id=r.task_id AND t.tenant_id=p.tenant_id AND t.owner_user_id=p.owner_user_id `
const chatWhere = projectWhere + ` AND t.deleted_at IS NULL AND r.chat_enabled AND r.chat_deleted_at IS NULL AND t.workbench_kind='internal_pentest' `
const chatColumns = `t.id,t.name AS display_name,t.active_llm_profile_id::text AS llm_profile_id,t.pinned_at,t.created_at,t.updated_at,EXISTS(SELECT 1 FROM ai_task_main_chat_run c WHERE c.task_id=t.id AND c.status='running' AND c.lease_until>clock_timestamp()) AS running`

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
		if e := tx.Raw(`SELECT p.id::text`+chatJoin+` WHERE `+projectWhere+` AND t.deleted_at IS NULL AND r.chat_enabled AND t.workbench_kind='internal_pentest' AND t.id=?`, assets.DefaultTenantID, user, id).Scan(&p).Error; e != nil {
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
		if e := tx.Exec(`UPDATE intranet_run SET chat_deleted_at=COALESCE(chat_deleted_at,clock_timestamp()) WHERE task_id=?`, id).Error; e != nil {
			return e
		}
		return tx.Exec(`UPDATE ai_task_main_chat_run SET status='stopping' WHERE task_id=? AND status='running'`, id).Error
	})
}
func (s *Store) ExecutionProject(ctx context.Context, task airuntime.TaskExecution) (*app.Project, error) {
	var out app.Project
	q := s.DB.WithContext(ctx).Raw(`SELECT `+projectColumns+chatJoin+` WHERE `+projectWhere+` AND t.id=? AND t.workbench_kind='internal_pentest' AND t.deleted_at IS NULL AND m.role IN('admin','analyst') AND tianqiong_ai.task_run_live(t.id,t.owner_user_id,?::uuid)`, task.TenantID, task.UserID, task.ID, task.RunID).Scan(&out)
	if q.Error != nil {
		return nil, q.Error
	}
	if out.ID == "" {
		return nil, app.ErrNotFound
	}
	scoped := out.ForTask()
	return &scoped, nil
}
func (s *Store) SaveReport(ctx context.Context, task airuntime.TaskExecution, report string) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		p, e := s.ExecutionProject(ctx, task)
		if e != nil {
			return e
		}
		if _, e = project(tx, task.UserID, p.ID, true, true); e != nil {
			return e
		}
		if e = liveTask(tx, task.UserID, p.ID, task.ID, task.RunID); e != nil {
			return e
		}
		return tx.Exec(`UPDATE intranet_run SET report=? WHERE task_id=? AND project_id=?`, report, task.ID, p.ID).Error
	})
}
