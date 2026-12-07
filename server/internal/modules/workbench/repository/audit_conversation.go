package repository

import (
	"context"

	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"gorm.io/gorm"
)

const conversationJoin = ownerJoin + ` JOIN public.workbench_run r ON r.project_id=p.id
 JOIN public.ai_task t ON t.id=r.task_id AND t.tenant_id=p.tenant_id AND t.owner_user_id=p.owner_user_id `
const conversationWhere = ownerWhere + ` AND p.kind='code_audit' AND t.workbench_kind='code_audit' AND t.deleted_at IS NULL AND r.chat_enabled `
const conversationColumns = `t.id,t.name AS display_name,t.active_llm_profile_id::text AS llm_profile_id,t.pinned_at,t.created_at,t.updated_at,
 EXISTS(SELECT 1 FROM public.ai_task_main_chat_run c WHERE c.task_id=t.id AND c.status='running' AND c.lease_until>clock_timestamp()) AS running`

// Filter task-only runs and deleted conversations before the cursor and limit.
// Background execution and task evidence have a separate lifecycle.
func (s *Store) ListAuditConversations(ctx context.Context, user int, before int64) ([]app.AuditConversation, error) {
	items := []app.AuditConversation{}
	err := s.DB.WithContext(ctx).Raw(`SELECT `+conversationColumns+conversationJoin+` WHERE `+conversationWhere+`
 AND r.chat_deleted_at IS NULL AND (?=0 OR t.id<?) ORDER BY t.id DESC LIMIT 51`, assets.DefaultTenantID, user, before, before).Scan(&items).Error
	return items, err
}

func (s *Store) GetAuditConversation(ctx context.Context, user int, id int64) (*app.AuditConversation, error) {
	var out app.AuditConversation
	q := s.DB.WithContext(ctx).Raw(`SELECT `+conversationColumns+conversationJoin+` WHERE `+conversationWhere+` AND r.chat_deleted_at IS NULL AND t.id=?`, assets.DefaultTenantID, user, id).Scan(&out)
	if q.Error != nil {
		return nil, q.Error
	}
	if out.ID == 0 {
		return nil, app.ErrNotFound
	}
	return &out, nil
}

func (s *Store) DeleteAuditConversation(ctx context.Context, user int, id int64) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var project string
		if err := tx.Raw(`SELECT p.id::text`+conversationJoin+` WHERE `+conversationWhere+` AND t.id=?`, assets.DefaultTenantID, user, id).Scan(&project).Error; err != nil {
			return err
		}
		if project == "" {
			return app.ErrNotFound
		}
		// Match project reclamation's lock order: project/authorization, then task.
		if _, err := lockProject(ctx, tx, user, project); err != nil {
			return err
		}
		var task int64
		if err := tx.Raw(`SELECT t.id FROM public.ai_task t JOIN public.workbench_run r ON r.task_id=t.id
 WHERE t.id=? AND r.project_id=? AND t.tenant_id=? AND t.owner_user_id=? AND t.workbench_kind='code_audit' AND t.deleted_at IS NULL FOR UPDATE OF t`, id, project, assets.DefaultTenantID, user).Scan(&task).Error; err != nil {
			return err
		}
		if task == 0 {
			return app.ErrNotFound
		}
		if err := tx.Exec(`UPDATE public.workbench_run SET chat_deleted_at=COALESCE(chat_deleted_at,clock_timestamp()) WHERE task_id=?`, id).Error; err != nil {
			return err
		}
		// Revoke tool-write authority immediately. Controller heartbeat cancels the
		// in-process reply too; a concurrent new turn must take the task lock first.
		return tx.Exec(`UPDATE public.ai_task_main_chat_run SET status='stopping' WHERE task_id=? AND owner_user_id=? AND status='running'`, id, user).Error
	})
}
