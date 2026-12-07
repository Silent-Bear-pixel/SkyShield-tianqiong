package infrastructure

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	app "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	auditapp "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	auditinfra "github.com/yyhuni/lunafox/server/internal/modules/workbench/infrastructure"
)

type ResourceArtifacts struct {
	Root         string
	FirmwareRoot string
}

func artifactParent(root *os.Root, path string) error {
	current := ""
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := root.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("invalid AI artifact parent")
		}
	}
	return nil
}
func (f ResourceArtifacts) CleanResourceArtifacts(ctx context.Context, item app.DeletionReceipt) error {
	if !filepath.IsAbs(f.Root) || f.Root == "/" || item.OwnerUserID <= 0 {
		return app.ErrInvalidInput
	}
	tenant, err := uuid.Parse(item.TenantID)
	if err != nil || tenant.String() != item.TenantID {
		return app.ErrInvalidInput
	}
	if item.Kind == "task" {
		if err := (auditinfra.RunArtifacts{Root: f.Root}).CleanRunArtifacts(ctx, auditapp.RunDeletion{TaskID: item.TaskID, ExplorationID: item.ExplorationID, TenantID: item.TenantID, OwnerUserID: item.OwnerUserID}); err != nil {
			return err
		}
	}
	if item.Kind == "task" && item.FirmwareRunID != "" {
		if id, err := uuid.Parse(item.FirmwareRunID); err != nil || id.String() != item.FirmwareRunID {
			return app.ErrInvalidInput
		}
		base := f.FirmwareRoot
		if base == "" {
			base = filepath.Join(f.Root, "firmware")
		}
		if !filepath.IsAbs(base) || base == "/" {
			return app.ErrInvalidInput
		}
		dir, err := os.OpenRoot(base)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil {
			defer dir.Close()
			if err = artifactParent(dir, "runs"); err != nil {
				return err
			}
			if err = dir.RemoveAll(filepath.Join("runs", item.FirmwareRunID)); err != nil {
				return err
			}
		}
	}

	root, err := os.OpenRoot(f.Root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	userPath := filepath.Join(item.TenantID, fmt.Sprintf("user-%d", item.OwnerUserID))
	if err = artifactParent(root, userPath); err != nil {
		return err
	}
	user, err := root.OpenRoot(userPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer user.Close()
	var paths []string
	var transcriptPrefix string
	switch item.Kind {
	case "conversation":
		id, e := uuid.Parse(item.ResourceID)
		if e != nil || id.String() != item.ResourceID {
			return app.ErrInvalidInput
		}
		paths = []string{filepath.Join("work", "sessions", item.ResourceID), filepath.Join("traffic", "conversation-"+item.ResourceID), filepath.Join("work", ".traffic-ca", "conversation-"+item.ResourceID+".pem")}
		transcriptPrefix = item.ResourceID
	case "task":
		paths = []string{filepath.Join("traffic", fmt.Sprintf("task-%d", item.TaskID)), filepath.Join("work", ".traffic-ca", fmt.Sprintf("task-%d.pem", item.TaskID))}
	case "task_conversation":
		if item.TaskID <= 0 || item.ExplorationID <= 0 {
			return app.ErrInvalidInput
		}
		transcriptPrefix = fmt.Sprintf("exp%d-main", item.ExplorationID)
	default:
		return app.ErrInvalidInput
	}
	for _, path := range paths {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = artifactParent(user, filepath.Dir(path)); err != nil {
			return err
		}
		if err = user.RemoveAll(path); err != nil {
			return err
		}
	}
	if transcriptPrefix != "" {
		for _, directory := range []string{"transcripts", filepath.Join("work", "noa")} {
			if err = artifactParent(user, directory); err != nil {
				return err
			}
			dir, e := user.Open(directory)
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			if e != nil {
				return e
			}
			entries, e := dir.ReadDir(-1)
			_ = dir.Close()
			if e != nil {
				return e
			}
			for _, entry := range entries {
				name := entry.Name()
				// Require a filename boundary: exp1-main must never match exp1-mainly.
				if name != transcriptPrefix && !strings.HasPrefix(name, transcriptPrefix+".") && !(item.Kind == "task_conversation" && strings.HasPrefix(name, transcriptPrefix+"-s")) {
					continue
				}
				if err = ctx.Err(); err != nil {
					return err
				}
				if err = user.RemoveAll(filepath.Join(directory, name)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
