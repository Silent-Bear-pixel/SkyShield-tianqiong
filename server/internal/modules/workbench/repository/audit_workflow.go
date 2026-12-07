package repository

import (
	"context"
	"fmt"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"gorm.io/gorm"
)

func (s *Store) AuditCheckpoints(ctx context.Context, task airuntime.TaskExecution) ([]app.AuditCheckpoint, error) {
	if _, err := s.ExecutionSource(ctx, task); err != nil {
		return nil, err
	}
	items := []app.AuditCheckpoint{}
	err := s.DB.WithContext(ctx).Raw(`SELECT phase,status,summary,updated_at FROM public.code_audit_checkpoint WHERE task_id=? ORDER BY updated_at,phase`, task.ID).Scan(&items).Error
	return items, err
}

// The task lock serializes checkpoints with deletion and main-chat admission.
// Every mutation rechecks the current execution lease inside the transaction.
func (s *Store) WriteAuditCheckpoint(ctx context.Context, task airuntime.TaskExecution, next *app.AuditCheckpoint, restart bool) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`SELECT id FROM public.ai_task WHERE id=? FOR UPDATE`, task.ID).Error; err != nil {
			return err
		}
		store := &Store{DB: tx}
		if _, err := store.ExecutionSource(ctx, task); err != nil {
			return err
		}
		items, err := store.AuditCheckpoints(ctx, task)
		if err != nil {
			return err
		}
		if next == nil {
			if restart && len(items) > 0 && len(app.PendingAuditPhases(items)) > 0 {
				return fmt.Errorf("未完成的审计应继续推进，不能重置进度")
			}
			for _, phase := range app.AuditPhases {
				if err := tx.Exec(`INSERT INTO public.code_audit_checkpoint(task_id,phase,status) VALUES(?,?,'pending') ON CONFLICT(task_id,phase) DO NOTHING`, task.ID, phase).Error; err != nil {
					return err
				}
			}
			if restart {
				return tx.Exec(`UPDATE public.code_audit_checkpoint SET status='pending',summary='',updated_at=clock_timestamp() WHERE task_id=?`, task.ID).Error
			}
			return nil
		}
		if len(items) != len(app.AuditPhases) {
			return fmt.Errorf("先调用 audit_workflow action=start")
		}
		if err := app.ValidateAuditCheckpoint(items, *next); err != nil {
			return err
		}
		if next.Status == "reviewed" && next.Phase != "REPORT" {
			var unread bool
			if err := tx.Raw(`SELECT EXISTS(SELECT 1 FROM public.code_audit_file f JOIN public.workbench_run r ON r.revision_id=f.revision_id WHERE r.task_id=? AND f.text) AND NOT EXISTS(SELECT 1 FROM public.code_audit_source_read WHERE task_id=?)`, task.ID, task.ID).Scan(&unread).Error; err != nil {
				return err
			}
			if unread {
				return fmt.Errorf("尚未读取任何文本源码，不能登记已审查；先调用 source_read 获取实际证据")
			}
		}
		// Changing an earlier conclusion invalidates downstream review/report.
		if next.Phase != "REPORT" {
			phases := []string{"REPORT"}
			if next.Phase != "REVIEW" {
				phases = append(phases, "REVIEW")
			}
			if err := tx.Exec(`UPDATE public.code_audit_checkpoint SET status='pending',summary='',updated_at=clock_timestamp() WHERE task_id=? AND phase IN ?`, task.ID, phases).Error; err != nil {
				return err
			}
		}
		if err := tx.Exec(`UPDATE public.code_audit_checkpoint SET status=?,summary=?,updated_at=clock_timestamp() WHERE task_id=? AND phase=?`, next.Status, next.Summary, task.ID, next.Phase).Error; err != nil {
			return err
		}
		if task.ExecutionMode == "main_chat" {
			id, err := ensureAuditIntent(tx, ctx, task, next.Phase)
			if err != nil {
				return err
			}
			state := "done"
			if next.Status == "blocked" {
				state = "blocked"
			}
			return tx.Exec(`UPDATE tianqiong_ai.exploration_nodes SET state=? WHERE id=?`, state, id).Error
		}
		return nil
	})
}
