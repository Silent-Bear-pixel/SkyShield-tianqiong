package repository

import (
	"context"
	"strconv"

	"github.com/lib/pq"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"gorm.io/gorm"
)

const deletionColumns = `run_id,project_id,task_id,COALESCE(exploration_id,0) AS exploration_id,tenant_id,owner_user_id,findings,files_cleaned_at IS NULL AS cleanup_pending`

func (s *Store) DeleteRun(ctx context.Context, user int, project, run string) (app.RunDeletion, error) {
	var out app.RunDeletion
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		p, err := lockProject(ctx, tx, user, project)
		if err != nil {
			return err
		}
		var request string
		if err := tx.Raw(`SELECT request_id::text FROM public.workbench_run WHERE id=? AND project_id=?
 UNION ALL SELECT request_id::text FROM public.code_audit_run_deletion WHERE run_id=? AND project_id=? LIMIT 1`, run, project, run, project).Scan(&request).Error; err != nil {
			return err
		}
		if request == "" {
			return app.ErrNotFound
		}
		// Serialize deletion with retries of the original create request.
		if err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended(?,0))`, project+request).Error; err != nil {
			return err
		}
		// Match conversation deletion and source reclamation's admission order.
		var task struct{ ID, ExplorationID int64 }
		if err := tx.Raw(`SELECT t.id,COALESCE(t.exploration_id,0) AS exploration_id FROM public.ai_task t
 JOIN public.workbench_run r ON r.task_id=t.id
 WHERE r.id=? AND r.project_id=? AND t.tenant_id=? AND t.owner_user_id=? AND t.workbench_kind='code_audit'
 FOR UPDATE OF t`, run, project, assets.DefaultTenantID, user).Scan(&task).Error; err != nil {
			return err
		}
		if task.ID == 0 {
			if err := tx.Raw(`SELECT `+deletionColumns+` FROM public.code_audit_run_deletion WHERE run_id=? AND project_id=? AND tenant_id=? AND owner_user_id=?`, run, project, assets.DefaultTenantID, user).Scan(&out).Error; err != nil {
				return err
			}
			if out.ID == "" {
				return app.ErrNotFound
			}
			return nil
		}
		var busy bool
		if err := tx.Raw(`SELECT t.queued OR (t.status='running' AND COALESCE(t.lease_until>clock_timestamp(),false))
 OR EXISTS(SELECT 1 FROM public.ai_task_main_chat_run c WHERE c.task_id=t.id AND c.lease_until>clock_timestamp())
 OR EXISTS(SELECT 1 FROM public.ai_side_session s JOIN public.ai_side_exchange e ON e.session_id=s.id WHERE s.task_id=t.id AND e.status='running' AND e.lease_until>clock_timestamp())
 OR EXISTS(SELECT 1 FROM public.ai_finding_case_review r WHERE r.task_id=t.id AND r.state IN ('queued','running'))
 OR EXISTS(SELECT 1 FROM public.ai_agent_trigger_job j WHERE j.source_task_id=t.id AND j.status IN ('queued','running'))
 OR EXISTS(SELECT 1 FROM public.ai_finding_retest r JOIN tianqiong_ai.findings f ON f.id=r.finding_id WHERE f.task_id=t.id AND r.status IN ('pending','running'))
 OR EXISTS(SELECT 1 FROM public.ai_task_archive a WHERE a.task_id=t.id)
 FROM public.ai_task t WHERE t.id=?`, task.ID).Scan(&busy).Error; err != nil {
			return err
		}
		if busy {
			return app.ErrRunBusy
		}
		if err := tx.Exec(`SELECT set_config('tianqiong.execution_mode','code_audit_delete',true),set_config('tianqiong.task_id',?,true),set_config('tianqiong.owner_user_id',?,true)`, strconv.FormatInt(task.ID, 10), strconv.Itoa(user)).Error; err != nil {
			return err
		}
		if err := tx.Exec(`INSERT INTO public.code_audit_run_deletion(run_id,project_id,request_id,task_id,exploration_id,tenant_id,owner_user_id,findings)
 SELECT r.id,r.project_id,r.request_id,t.id,t.exploration_id,t.tenant_id,t.owner_user_id,(SELECT count(*) FROM tianqiong_ai.findings WHERE task_id=t.id)
 FROM public.workbench_run r JOIN public.ai_task t ON t.id=r.task_id WHERE r.id=?`, run).Error; err != nil {
			return err
		}
		var historicalRisks []int64
		if err := tx.Raw(`SELECT vulnerability_id FROM public.workbench_finding_occurrence WHERE run_id=? AND vulnerability_id IS NOT NULL`, run).Scan(&historicalRisks).Error; err != nil {
			return err
		}
		// Only this task's payload is removed; uploaded source and project assets
		// remain reusable. Foreign keys reclaim graph edges, activity and sessions.
		steps := []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM public.workbench_finding_occurrence WHERE run_id=?`, []any{run}},
			{`DELETE FROM public.ai_finding_case_review WHERE task_id=?`, []any{task.ID}},
			{`DELETE FROM tianqiong_ai.finding_cases WHERE task_id=?`, []any{task.ID}},
			{`DELETE FROM tianqiong_ai.findings WHERE task_id=?`, []any{task.ID}},
			{`INSERT INTO public.ai_llm_record_epoch(tenant_id,owner_user_id,task_id,generation) VALUES(?,?,?,1) ON CONFLICT(tenant_id,owner_user_id,task_id) DO UPDATE SET generation=ai_llm_record_epoch.generation+1`, []any{assets.DefaultTenantID, user, task.ID}},
			{`DELETE FROM public.ai_llm_record WHERE tenant_id=? AND owner_user_id=? AND task_id=?`, []any{assets.DefaultTenantID, user, task.ID}},
			{`DELETE FROM public.code_audit_source_read WHERE task_id=?`, []any{task.ID}},
			{`DELETE FROM public.workbench_run WHERE id=?`, []any{run}},
			{`DELETE FROM tianqiong_ai.exploration_anchors WHERE node_id IN (SELECT id FROM tianqiong_ai.exploration_nodes WHERE exploration_id=?)`, []any{task.ExplorationID}},
			{`DELETE FROM public.ai_task WHERE id=?`, []any{task.ID}},
			{`DELETE FROM tianqiong_ai.explorations WHERE id=?`, []any{task.ExplorationID}},
		}
		for _, step := range steps {
			if err := tx.Exec(step.sql, step.args...).Error; err != nil {
				return err
			}
		}
		if len(historicalRisks) > 0 {
			if err := tx.Exec(`DELETE FROM public.vulnerability v WHERE v.id=ANY(?::bigint[]) AND v.workbench_kind='code_audit' AND v.asset_id=?
 AND NOT EXISTS(SELECT 1 FROM public.workbench_finding_occurrence o WHERE o.vulnerability_id=v.id)
 AND NOT EXISTS(SELECT 1 FROM public.ai_finding_risk_link l WHERE l.vulnerability_id=v.id)`, pq.Int64Array(historicalRisks), p.AssetID).Error; err != nil {
				return err
			}
		}
		return tx.Raw(`SELECT `+deletionColumns+` FROM public.code_audit_run_deletion WHERE run_id=?`, run).Scan(&out).Error
	})
	return out, err
}

func (s *Store) PendingRunDeletions(ctx context.Context) ([]app.RunDeletion, error) {
	items := []app.RunDeletion{}
	err := s.DB.WithContext(ctx).Raw(`SELECT ` + deletionColumns + ` FROM public.code_audit_run_deletion WHERE files_cleaned_at IS NULL ORDER BY deleted_at LIMIT 100`).Scan(&items).Error
	return items, err
}
func (s *Store) CompleteRunDeletion(ctx context.Context, id string) error {
	return s.DB.WithContext(ctx).Exec(`UPDATE public.code_audit_run_deletion SET files_cleaned_at=clock_timestamp() WHERE run_id=? AND files_cleaned_at IS NULL`, id).Error
}
