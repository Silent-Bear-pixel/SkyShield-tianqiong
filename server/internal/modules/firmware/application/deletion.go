package application

import "context"

type Deletion struct {
	ID             string `json:"id"`
	Kind           string `json:"kind"`
	ProjectID      string `json:"projectId"`
	TaskID         int64  `json:"taskId,string"`
	ExplorationID  int64  `json:"-"`
	TenantID       string `json:"-"`
	OwnerUserID    int    `json:"-"`
	CleanupPending bool   `json:"cleanupPending"`
}
type DeletionStore interface {
	DeleteRun(context.Context, int, string, string) (Deletion, error)
	DeleteTask(context.Context, int, int64) (Deletion, error)
	DeleteProjectData(context.Context, int, string) (Deletion, error)
	ProjectDeletions(context.Context, string) ([]Deletion, error)
	PendingDeletions(context.Context) ([]Deletion, error)
	CompleteDeletion(context.Context, string) error
	ProjectCleanupReady(context.Context, string) (bool, error)
}
type ArtifactCleaner interface {
	CleanArtifacts(context.Context, Deletion) error
}

func (f *Facade) DeleteRun(ctx context.Context, user int, project, run string) (Deletion, error) {
	if user <= 0 || !ValidID(project) || !ValidID(run) {
		return Deletion{}, ErrInvalid
	}
	item, err := f.Store.DeleteRun(ctx, user, project, run)
	if err == nil && f.Cleanup != nil {
		f.Cleanup.Clean(ctx, &item)
	}
	return item, err
}
func (f *Facade) DeleteTask(ctx context.Context, user int, task int64) (Deletion, error) {
	if user <= 0 || task <= 0 {
		return Deletion{}, ErrInvalid
	}
	item, err := f.Store.DeleteTask(ctx, user, task)
	if err == nil && f.Cleanup != nil {
		f.Cleanup.Clean(ctx, &item)
	}
	return item, err
}
func (f *Facade) DeleteProject(ctx context.Context, user int, project string) (Deletion, error) {
	if user <= 0 || !ValidID(project) {
		return Deletion{}, ErrInvalid
	}
	item, err := f.Store.DeleteProjectData(ctx, user, project)
	if err == nil && f.Cleanup != nil {
		// Reclaim all child task files before removing the uploaded images.
		items, e := f.Store.ProjectDeletions(ctx, project)
		if e == nil {
			for i := range items {
				if items[i].ProjectID == project && items[i].Kind == "run" {
					f.Cleanup.Clean(ctx, &items[i])
				}
			}
		}
		f.Cleanup.Clean(ctx, &item)
	}
	return item, err
}
