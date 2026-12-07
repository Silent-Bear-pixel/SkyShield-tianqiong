package infrastructure

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

type RunArtifacts struct{ Root string }

func (f RunArtifacts) CleanRunArtifacts(ctx context.Context, item app.RunDeletion) error {
	if !filepath.IsAbs(f.Root) || !app.ValidID(item.TenantID) || item.OwnerUserID <= 0 || item.TaskID <= 0 || item.ExplorationID < 0 {
		return app.ErrInvalid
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
	if err = artifactParents(root, userPath); err != nil {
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
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = artifactParents(user, filepath.Join("work", "tasks")); err != nil {
		return err
	}
	if err = user.RemoveAll(filepath.Join("work", "tasks", strconv.FormatInt(item.TaskID, 10))); err != nil {
		return err
	}
	if item.ExplorationID == 0 {
		return nil
	}
	prefix := fmt.Sprintf("exp%d-", item.ExplorationID)
	for _, directory := range []string{"transcripts", filepath.Join("work", "noa")} {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = artifactParents(user, directory); err != nil {
			return err
		}
		info, e := user.Lstat(directory)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("invalid audit artifact directory")
		}
		dir, e := user.Open(directory)
		if e != nil {
			return e
		}
		entries, e := dir.ReadDir(-1)
		_ = dir.Close()
		if e != nil {
			return e
		}
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name(), prefix) {
				continue
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			if err = user.RemoveAll(filepath.Join(directory, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// Reject symlinked ancestors as well as escapes: a link within the data root
// must not redirect one task's deletion into another user's/task's files.
func artifactParents(root *os.Root, path string) error {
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
			return fmt.Errorf("invalid audit artifact directory")
		}
	}
	return nil
}
