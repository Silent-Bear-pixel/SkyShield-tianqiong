package repository

import (
	"context"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

func (s *Store) RecordSourceRead(ctx context.Context, task airuntime.TaskExecution, path string, start, end int) error {
	source, err := s.ExecutionSource(ctx, task)
	if err != nil {
		return err
	}
	q := s.DB.WithContext(ctx).Exec(`INSERT INTO public.code_audit_source_read(task_id,revision_id,path,start_line,end_line,run_id)
 SELECT ?,f.revision_id,f.path,?,?,?::uuid FROM public.code_audit_file f
 WHERE f.revision_id=? AND f.path=? AND f.text AND tianqiong_ai.task_run_live(?,?,?::uuid)
 ON CONFLICT(task_id,revision_id,path,start_line,end_line) DO UPDATE SET run_id=EXCLUDED.run_id,created_at=clock_timestamp()`, task.ID, start, end, task.RunID, source.RevisionID, path, task.ID, task.UserID, task.RunID)
	if q.Error != nil {
		return q.Error
	}
	if q.RowsAffected != 1 {
		return app.ErrNotFound
	}
	return nil
}

func (s *Store) SourceReadCovered(ctx context.Context, task airuntime.TaskExecution, path string, start, end int) (bool, error) {
	source, err := s.ExecutionSource(ctx, task)
	if err != nil {
		return false, err
	}
	var ranges []struct{ StartLine, EndLine int }
	err = s.DB.WithContext(ctx).Raw(`SELECT start_line,end_line FROM public.code_audit_source_read WHERE task_id=? AND revision_id=? AND path=? AND start_line<=? AND end_line>=? ORDER BY start_line,end_line`, task.ID, source.RevisionID, path, end, start).Scan(&ranges).Error
	if err != nil {
		return false, err
	}
	next := start
	for _, r := range ranges {
		if r.StartLine > next {
			break
		}
		if r.EndLine >= next {
			next = r.EndLine + 1
		}
		if next > end {
			return true, nil
		}
	}
	return false, nil
}
