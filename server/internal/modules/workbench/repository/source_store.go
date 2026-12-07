package repository

import (
	"context"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

func (s *Store) ExecutionSource(ctx context.Context, task airuntime.TaskExecution) (app.ExecutionSource, error) {
	var out app.ExecutionSource
	q := s.DB.WithContext(ctx).Raw(`SELECT r.project_id::text,r.revision_id::text,r.skill_digest,r.execution_profile,p.asset_id
 FROM public.workbench_run r JOIN public.workbench_project p ON p.id=r.project_id
 JOIN public.organization o ON o.id=p.organization_id AND o.deleted_at IS NULL
 JOIN public.ai_task t ON t.id=r.task_id AND t.tenant_id=p.tenant_id AND t.owner_user_id=p.owner_user_id
 WHERE r.task_id=? AND p.tenant_id=? AND p.owner_user_id=? AND p.kind='code_audit' AND p.deleted_at IS NULL AND t.workbench_kind='code_audit'
 AND tianqiong_ai.task_run_live(t.id,t.owner_user_id,?::uuid)`, task.ID, task.TenantID, task.UserID, task.RunID).Scan(&out)
	if q.Error != nil {
		return out, q.Error
	}
	if out.RevisionID == "" {
		return out, app.ErrNotFound
	}
	return out, nil
}

func (s *Store) SourceFiles(ctx context.Context, task airuntime.TaskExecution, after, query string) ([]app.SourceFile, error) {
	source, err := s.ExecutionSource(ctx, task)
	if err != nil {
		return nil, err
	}
	items := []app.SourceFile{}
	q := s.DB.WithContext(ctx).Table("code_audit_file").Select("path,sha256,size,text").Where("revision_id=? AND path>?", source.RevisionID, after)
	if query != "" {
		q = q.Where("text AND position(convert_to(?,'UTF8') in content)>0", query)
	}
	err = q.Order("path").Limit(101).Scan(&items).Error
	return items, err
}
func (s *Store) SourceFile(ctx context.Context, task airuntime.TaskExecution, path string) (app.SourceFile, error) {
	source, err := s.ExecutionSource(ctx, task)
	if err != nil {
		return app.SourceFile{}, err
	}
	var file app.SourceFile
	q := s.DB.WithContext(ctx).Table("code_audit_file").Where("revision_id=? AND path=?", source.RevisionID, path).Scan(&file)
	if q.Error != nil {
		return file, q.Error
	}
	if file.Path == "" {
		return file, app.ErrNotFound
	}
	return file, nil
}
