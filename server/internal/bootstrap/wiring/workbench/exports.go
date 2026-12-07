package workbenchwiring

import (
	"context"

	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/workbench/infrastructure"
	repo "github.com/yyhuni/lunafox/server/internal/modules/workbench/repository"
	"gorm.io/gorm"
)

type WorkbenchStore interface {
	app.Store
	infra.SourceStore
}

// The task, its immutable source binding and request receipt share one commit.
// A task is deliberately created unqueued; normal task control starts it only
// after the binding is visible to the runner.
func NewWorkbenchStoreAdapter(db *gorm.DB) WorkbenchStore {
	return &repo.Store{DB: db, CreateTask: func(ctx context.Context, tx *gorm.DB, in aiapp.CreateTaskInput) (*aiapp.Task, error) {
		return aiapp.NewTaskFacade(airepo.NewTaskStore(tx), nil, nil).Create(ctx, in)
	}}
}
func NewWorkbenchApplicationService(store WorkbenchStore) *app.Facade {
	return &app.Facade{Store: store, SkillDigest: infra.SkillDigest()}
}

func NewWorkbenchRunDeletionController(store WorkbenchStore, root string, busy func(int64) bool) *app.RunDeletionController {
	return &app.RunDeletionController{Store: store, Files: infra.RunArtifacts{Root: root}, Busy: busy}
}
