package firmwarewiring

import (
	"context"
	"os"
	"path/filepath"

	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/firmware/infrastructure"
	repo "github.com/yyhuni/lunafox/server/internal/modules/firmware/repository"
	"gorm.io/gorm"
)

func NewFirmwareApplicationService(db *gorm.DB, aiRoot string) *app.Facade {
	root := os.Getenv("SKYSHIELD_FIRMWARE_DATA_DIR")
	if root == "" {
		root = filepath.Join(aiRoot, "firmware")
	}
	root, _ = filepath.Abs(root)
	image := os.Getenv("SKYSHIELD_FIRMWARE_WORKER_IMAGE")
	if image == "" {
		image = "skyshield-firmware-worker:1.0"
	}
	store := &repo.Store{DB: db, CreateTask: func(ctx context.Context, tx *gorm.DB, in aiapp.CreateTaskInput) (*aiapp.Task, error) {
		return aiapp.NewTaskFacade(airepo.NewTaskStore(tx), nil, nil).Create(ctx, in)
	}}
	return &app.Facade{Store: store, Storage: infra.ImageStorage{Root: root}, Runner: &infra.ContainerRunner{Root: root, Image: image, Volume: os.Getenv("SKYSHIELD_FIRMWARE_DATA_VOLUME")}, PDF: &infra.ReportPDF{}, Cleanup: &app.DeletionController{Store: store, Files: infra.DeletionArtifacts{Root: root, AIRoot: aiRoot}}}
}

var _ app.Store = (*repo.Store)(nil)
