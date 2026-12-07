package infrastructure

import (
	"context"
	"errors"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	auditapp "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	auditinfra "github.com/yyhuni/lunafox/server/internal/modules/workbench/infrastructure"
	"os"
	"path/filepath"
)

type DeletionArtifacts struct{ Root, AIRoot string }

func (f DeletionArtifacts) CleanArtifacts(ctx context.Context, item app.Deletion) error {
	if !filepath.IsAbs(f.Root) || !app.ValidID(item.ID) || !app.ValidID(item.ProjectID) {
		return app.ErrInvalid
	}
	var directory, name string
	switch item.Kind {
	case "run":
		if err := (auditinfra.RunArtifacts{Root: f.AIRoot}).CleanRunArtifacts(ctx, auditapp.RunDeletion{TaskID: item.TaskID, ExplorationID: item.ExplorationID, TenantID: item.TenantID, OwnerUserID: item.OwnerUserID}); err != nil {
			return err
		}
		directory, name = "runs", item.ID
	case "project":
		if item.ID != item.ProjectID {
			return app.ErrInvalid
		}
		directory, name = "images", item.ProjectID
	default:
		return app.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(f.Root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	// Reject symlinked parent directories, even if they point inside this root.
	info, err := root.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return app.ErrInvalid
	}
	parent, err := root.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer parent.Close()
	// RemoveAll removes a target symlink itself without following it.
	return parent.RemoveAll(name)
}
