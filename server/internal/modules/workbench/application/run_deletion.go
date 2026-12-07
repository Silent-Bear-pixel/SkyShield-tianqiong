package application

import (
	"context"
	"errors"
)

var ErrRunBusy = errors.New("audit task still has active executions")
var ErrRunDeleted = errors.New("audit creation request refers to a deleted task")

type RunDeletion struct {
	ID             string `json:"id" gorm:"column:run_id"`
	ProjectID      string `json:"-"`
	TaskID         int64  `json:"taskId,string"`
	ExplorationID  int64  `json:"-"`
	TenantID       string `json:"-"`
	OwnerUserID    int    `json:"-"`
	Findings       int64  `json:"findings"`
	CleanupPending bool   `json:"cleanupPending"`
}

type RunDeletionStore interface {
	DeleteRun(context.Context, int, string, string) (RunDeletion, error)
	PendingRunDeletions(context.Context) ([]RunDeletion, error)
	CompleteRunDeletion(context.Context, string) error
}

type RunArtifactCleaner interface {
	CleanRunArtifacts(context.Context, RunDeletion) error
}

func (f *Facade) DeleteRun(ctx context.Context, user int, project, run string) (RunDeletion, error) {
	if user <= 0 || !ValidID(project) || !ValidID(run) {
		return RunDeletion{}, ErrInvalid
	}
	result, err := f.Store.DeleteRun(ctx, user, project, run)
	if err == nil && f.RunCleanup != nil {
		f.RunCleanup.Clean(ctx, &result)
	}
	return result, err
}
