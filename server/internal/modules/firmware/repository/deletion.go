package repository

import (
	"context"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"gorm.io/gorm"
	"strconv"
)

const deletionColumns = `id::text,kind,project_id::text,task_id,COALESCE(exploration_id,0) AS exploration_id,tenant_id::text,owner_user_id,files_cleaned_at IS NULL AS cleanup_pending`

func lockDeletionProject(tx *gorm.DB, user int, id string) error {
	var found string
	if err := tx.Raw(`SELECT p.id::text`+projectJoin+` WHERE p.tenant_id=? AND p.owner_user_id=? AND p.id=? AND m.role IN ('admin','analyst') FOR UPDATE OF p FOR SHARE OF o,m,u,ten`, assets.DefaultTenantID, user, id).Scan(&found).Error; err != nil {
		return err
	}
	if found == "" {
		return app.ErrNotFound
	}
	return nil
}
func deletionReceipt(tx *gorm.DB, user int, project, id, kind string) (app.Deletion, error) {
	var out app.Deletion
	err := tx.Raw(`SELECT `+deletionColumns+` FROM public.firmware_deletion WHERE id=? AND project_id=? AND tenant_id=? AND owner_user_id=? AND kind=?`, id, project, assets.DefaultTenantID, user, kind).Scan(&out).Error
	return out, err
}
func (s *Store) DeleteTask(ctx context.Context, user int, task int64) (app.Deletion, error) {
	var bound struct{ ProjectID, ID string }
	err := s.DB.WithContext(ctx).Raw(`SELECT r.project_id::text,r.id::text FROM firmware_run r JOIN ai_task t ON t.id=r.task_id WHERE t.id=? AND t.tenant_id=? AND t.owner_user_id=? AND t.workbench_kind='firmware_audit'
 UNION ALL SELECT project_id::text,id::text FROM firmware_deletion WHERE task_id=? AND tenant_id=? AND owner_user_id=? AND kind='run' LIMIT 1`, task, assets.DefaultTenantID, user, task, assets.DefaultTenantID, user).Scan(&bound).Error
	if err != nil {
		return app.Deletion{}, err
	}
	if bound.ID == "" {
		return app.Deletion{}, app.ErrNotFound
	}
	return s.DeleteRun(ctx, user, bound.ProjectID, bound.ID)
}
func (s *Store) DeleteRun(ctx context.Context, user int, project, run string) (app.Deletion, error) {
	var out app.Deletion
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockDeletionProject(tx, user, project); err != nil {
			return err
		}
		var err error
		out, err = deleteFirmwareRun(tx, user, project, run)
		return err
	})
	return out, err
}
func deleteFirmwareRun(tx *gorm.DB, user int, project, run string) (app.Deletion, error) {
	out, err := deletionReceipt(tx, user, project, run, "run")
	if err != nil || out.ID != "" {
		return out, err
	}
	var task struct{ ID, ExplorationID int64 }
	if err = tx.Raw(`SELECT t.id,COALESCE(t.exploration_id,0) AS exploration_id FROM ai_task t JOIN firmware_run r ON r.task_id=t.id
 WHERE r.id=? AND r.project_id=? AND t.tenant_id=? AND t.owner_user_id=? AND t.workbench_kind='firmware_audit' FOR UPDATE OF t`, run, project, assets.DefaultTenantID, user).Scan(&task).Error; err != nil {
		return out, err
	}
	if task.ID == 0 {
		return out, app.ErrNotFound
	}
	var busy bool
	if err = tx.Raw(`SELECT t.queued OR COALESCE(t.lease_until>clock_timestamp(),false)
 OR EXISTS(SELECT 1 FROM ai_task_main_chat_run c WHERE c.task_id=t.id AND c.lease_until>clock_timestamp())
 OR EXISTS(SELECT 1 FROM ai_side_session s JOIN ai_side_exchange e ON e.session_id=s.id WHERE s.task_id=t.id AND e.status='running' AND e.lease_until>clock_timestamp())
 OR EXISTS(SELECT 1 FROM ai_finding_case_review r WHERE r.task_id=t.id AND r.state IN ('queued','running'))
 OR EXISTS(SELECT 1 FROM ai_agent_trigger_job j WHERE j.source_task_id=t.id AND j.status IN ('queued','running'))
 OR EXISTS(SELECT 1 FROM ai_finding_retest r JOIN tianqiong_ai.findings f ON f.id=r.finding_id WHERE f.task_id=t.id AND r.status IN ('pending','running'))
 OR EXISTS(SELECT 1 FROM ai_task_archive a WHERE a.task_id=t.id)
 FROM ai_task t WHERE t.id=?`, task.ID).Scan(&busy).Error; err != nil {
		return out, err
	}
	if busy {
		return out, app.ErrBusy
	}
	if err = tx.Exec(`SELECT set_config('tianqiong.execution_mode','firmware_delete',true),set_config('tianqiong.task_id',?,true),set_config('tianqiong.owner_user_id',?,true)`, strconv.FormatInt(task.ID, 10), strconv.Itoa(user)).Error; err != nil {
		return out, err
	}
	if err = tx.Exec(`INSERT INTO firmware_deletion(id,kind,project_id,request_id,task_id,exploration_id,tenant_id,owner_user_id)
 SELECT r.id,'run',r.project_id,r.request_id,t.id,t.exploration_id,t.tenant_id,t.owner_user_id FROM firmware_run r JOIN ai_task t ON t.id=r.task_id WHERE r.id=?`, run).Error; err != nil {
		return out, err
	}
	steps := []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM firmware_finding WHERE run_id=?`, []any{run}},
		{`DELETE FROM firmware_check WHERE run_id=?`, []any{run}},
		{`DELETE FROM firmware_evidence WHERE run_id=?`, []any{run}},
		{`DELETE FROM ai_finding_case_review WHERE task_id=?`, []any{task.ID}},
		{`DELETE FROM tianqiong_ai.finding_cases WHERE task_id=?`, []any{task.ID}},
		{`DELETE FROM tianqiong_ai.findings WHERE task_id=?`, []any{task.ID}},
		{`INSERT INTO ai_llm_record_epoch(tenant_id,owner_user_id,task_id,generation) VALUES(?,?,?,1) ON CONFLICT(tenant_id,owner_user_id,task_id) DO UPDATE SET generation=ai_llm_record_epoch.generation+1`, []any{assets.DefaultTenantID, user, task.ID}},
		{`DELETE FROM ai_llm_record WHERE tenant_id=? AND owner_user_id=? AND task_id=?`, []any{assets.DefaultTenantID, user, task.ID}},
		{`DELETE FROM firmware_run WHERE id=?`, []any{run}},
		{`DELETE FROM tianqiong_ai.exploration_anchors WHERE node_id IN(SELECT id FROM tianqiong_ai.exploration_nodes WHERE exploration_id=?)`, []any{task.ExplorationID}},
		{`DELETE FROM ai_task WHERE id=?`, []any{task.ID}},
		{`DELETE FROM tianqiong_ai.explorations WHERE id=?`, []any{task.ExplorationID}},
	}
	for _, step := range steps {
		if err = tx.Exec(step.sql, step.args...).Error; err != nil {
			return out, err
		}
	}
	return deletionReceipt(tx, user, project, run, "run")
}
func (s *Store) DeleteProjectData(ctx context.Context, user int, id string) (app.Deletion, error) {
	var out app.Deletion
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockDeletionProject(tx, user, id); err != nil {
			return err
		}
		var err error
		out, err = deletionReceipt(tx, user, id, id, "project")
		if err != nil || out.ID != "" {
			return err
		}
		var runs []string
		// Lock all tasks in a fixed order before purging any. A later busy child
		// rolls the entire transaction back, including all deletion receipts.
		if err = tx.Raw(`SELECT r.id::text FROM firmware_run r JOIN ai_task t ON t.id=r.task_id WHERE r.project_id=? ORDER BY t.id FOR UPDATE OF t`, id).Scan(&runs).Error; err != nil {
			return err
		}
		for _, run := range runs {
			if _, err = deleteFirmwareRun(tx, user, id, run); err != nil {
				return err
			}
		}
		if err = tx.Exec(`DELETE FROM firmware_image WHERE project_id=?`, id).Error; err != nil {
			return err
		}
		if err = tx.Exec(`UPDATE firmware_project SET deleted_at=COALESCE(deleted_at,clock_timestamp()),description='' WHERE id=?`, id).Error; err != nil {
			return err
		}
		if err = tx.Exec(`INSERT INTO firmware_deletion(id,kind,project_id,tenant_id,owner_user_id) VALUES(?,'project',?,?,?)`, id, id, assets.DefaultTenantID, user).Error; err != nil {
			return err
		}
		out, err = deletionReceipt(tx, user, id, id, "project")
		return err
	})
	return out, err
}
func (s *Store) PendingDeletions(ctx context.Context) ([]app.Deletion, error) {
	items := []app.Deletion{}
	err := s.DB.WithContext(ctx).Raw(`SELECT ` + deletionColumns + ` FROM firmware_deletion WHERE files_cleaned_at IS NULL ORDER BY CASE WHEN kind='run' THEN 0 ELSE 1 END,deleted_at LIMIT 100`).Scan(&items).Error
	return items, err
}
func (s *Store) CompleteDeletion(ctx context.Context, id string) error {
	return s.DB.WithContext(ctx).Exec(`UPDATE firmware_deletion SET files_cleaned_at=clock_timestamp() WHERE id=? AND files_cleaned_at IS NULL`, id).Error
}
func (s *Store) ProjectCleanupReady(ctx context.Context, id string) (bool, error) {
	var ready bool
	err := s.DB.WithContext(ctx).Raw(`SELECT NOT EXISTS(SELECT 1 FROM firmware_deletion WHERE project_id=? AND kind='run' AND files_cleaned_at IS NULL)`, id).Scan(&ready).Error
	return ready, err
}

func (s *Store) ProjectDeletions(ctx context.Context, id string) ([]app.Deletion, error) {
	items := []app.Deletion{}
	err := s.DB.WithContext(ctx).Raw(`SELECT `+deletionColumns+` FROM firmware_deletion WHERE project_id=? AND files_cleaned_at IS NULL ORDER BY CASE WHEN kind='run' THEN 0 ELSE 1 END,deleted_at`, id).Scan(&items).Error
	return items, err
}
