package infrastructure

import (
	"context"
	"errors"
	"github.com/google/uuid"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"os"
	"path/filepath"
	"testing"
)

func TestFirmwareArtifactDeletionBoundaries(t *testing.T) {
	ctx := context.Background()
	root, airoot, outside := t.TempDir(), t.TempDir(), t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string) {
		t.Helper()
		must(os.MkdirAll(filepath.Dir(path), 0700))
		must(os.WriteFile(path, []byte("keep"), 0600))
	}
	item := app.Deletion{ID: uuid.NewString(), ProjectID: uuid.NewString(), Kind: "run", TenantID: uuid.NewString(), OwnerUserID: 1, TaskID: 1, ExplorationID: 1}
	clean := DeletionArtifacts{Root: root, AIRoot: airoot}
	keep := filepath.Join(outside, "keep")
	write(keep)
	write(filepath.Join(root, "runs", "neighbor", "keep"))
	must(os.Symlink(outside, filepath.Join(root, "runs", item.ID)))
	must(clean.CleanArtifacts(ctx, item))
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("symlink target removed")
	}
	// A symlinked parent cannot redirect deletion even inside a configured root.
	must(os.RemoveAll(filepath.Join(root, "runs")))
	must(os.Symlink(outside, filepath.Join(root, "runs")))
	if err := clean.CleanArtifacts(ctx, item); err == nil {
		t.Fatal("symlinked parent admitted")
	}
	must(os.Remove(filepath.Join(root, "runs")))
	write(filepath.Join(airoot, item.TenantID, "user-2", "work", "tasks", "1", "keep"))
	must(os.Symlink("user-2", filepath.Join(airoot, item.TenantID, "user-1")))
	if err := clean.CleanArtifacts(ctx, item); err == nil {
		t.Fatal("cross-user symlink admitted")
	}
	must(os.Remove(filepath.Join(airoot, item.TenantID, "user-1")))
	item.Kind = "project"
	item.ID = item.ProjectID
	write(filepath.Join(root, "images", item.ID, "image.bin"))
	write(filepath.Join(root, "images", "other", "keep"))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := clean.CleanArtifacts(cancelled, item); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored", err)
	}
	for range 2 {
		must(clean.CleanArtifacts(ctx, item))
	}
	if _, err := os.Stat(filepath.Join(root, "images", item.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("project source retained")
	}
	if _, err := os.Stat(filepath.Join(root, "images", "other", "keep")); err != nil {
		t.Fatal("other project removed")
	}
	item.ID = "../escape"
	if err := clean.CleanArtifacts(ctx, item); !errors.Is(err, app.ErrInvalid) {
		t.Fatal("invalid path accepted")
	}
}
