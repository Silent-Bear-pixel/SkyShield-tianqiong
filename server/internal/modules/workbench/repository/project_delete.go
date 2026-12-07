package repository

import (
	"context"

	assetapp "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"gorm.io/gorm"
)

func (s *Store) DeleteProject(ctx context.Context, user int, id string) (app.ProjectDeletion, error) {
	out := app.ProjectDeletion{ID: id}
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var project string
		q := tx.Raw(`SELECT p.id::text FROM public.workbench_project p
   JOIN public.tenant_membership m ON m.tenant_id=p.tenant_id AND m.user_id=p.owner_user_id
   JOIN public.auth_user u ON u.id=m.user_id AND u.is_active JOIN public.tenant ten ON ten.id=m.tenant_id AND ten.status='active'
   WHERE p.id=? AND p.tenant_id=? AND p.owner_user_id=? AND p.deleted_at IS NULL AND m.role IN ('admin','analyst') FOR UPDATE OF p FOR SHARE OF m,u,ten`, id, assetapp.DefaultTenantID, user).Scan(&project)
		if q.Error != nil {
			return q.Error
		}
		if project == "" {
			return app.ErrNotFound
		}
		// Use the task admission lock too: a new chat/start cannot race reclamation.
		var ids []int64
		if err := tx.Raw(`SELECT t.id FROM public.ai_task t JOIN public.workbench_run r ON r.task_id=t.id WHERE r.project_id=? ORDER BY t.id FOR UPDATE OF t`, id).Scan(&ids).Error; err != nil {
			return err
		}
		var busy bool
		if err := tx.Raw(`SELECT EXISTS(SELECT 1 FROM public.workbench_run r JOIN public.ai_task t ON t.id=r.task_id
   WHERE r.project_id=? AND (t.queued OR (t.status='running' AND t.lease_until>clock_timestamp()) OR EXISTS(SELECT 1 FROM public.ai_task_main_chat_run c WHERE c.task_id=t.id AND c.lease_until>clock_timestamp())))`, id).Scan(&busy).Error; err != nil {
			return err
		}
		if busy {
			return app.ErrProjectBusy
		}
		if err := tx.Raw(`SELECT count(*) AS files,COALESCE(sum(f.size),0) AS source_bytes FROM public.code_audit_file f JOIN public.code_audit_revision r ON r.id=f.revision_id WHERE r.project_id=?`, id).Scan(&out).Error; err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE public.workbench_project SET deleted_at=clock_timestamp() WHERE id=?`, id).Error; err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE public.ai_task SET deleted_at=clock_timestamp(),queued=FALSE,status=CASE WHEN status IN ('created','running','paused') THEN 'stopped' ELSE status END,updated_at=clock_timestamp() WHERE id IN (SELECT task_id FROM public.workbench_run WHERE project_id=?)`, id).Error; err != nil {
			return err
		}
		if err := tx.Exec(`DELETE FROM public.code_audit_source_read WHERE revision_id IN(SELECT id FROM public.code_audit_revision WHERE project_id=?)`, id).Error; err != nil {
			return err
		}
		// Retired static scans have no executor. Reclaim their historical evidence
		// only when the owner explicitly deletes this source project.
		if err := tx.Exec(`DELETE FROM public.code_audit_static_scan WHERE project_id=?`, id).Error; err != nil {
			return err
		}
		return tx.Exec(`DELETE FROM public.code_audit_file WHERE revision_id IN(SELECT id FROM public.code_audit_revision WHERE project_id=?)`, id).Error
	})
	return out, err
}
