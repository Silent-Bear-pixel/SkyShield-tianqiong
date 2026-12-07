package infrastructure

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

func TestRunArtifactsReclaimsOnlyBoundTask(t *testing.T) {
	root := t.TempDir()
	tenant := "00000000-0000-0000-0000-000000000001"
	user := filepath.Join(root, tenant, "user-1")
	write := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("private audit data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	removed := []string{"transcripts/exp1-main.jsonl", "transcripts/exp1-main-s2.jsonl", "transcripts/exp1-worker-i3/subagents/agent-4.jsonl", "work/noa/exp1-planner/archive.json", "work/tasks/1/cmd-output/result.txt"}
	kept := []string{"transcripts/exp10-main.jsonl", "transcripts/unrelated-chat.jsonl", "work/tasks/10/result.txt", "work/noa/exp10-planner/archive.json"}
	for _, name := range append(append([]string{}, removed...), kept...) {
		write(filepath.Join(user, name))
	}
	otherUser := filepath.Join(root, tenant, "user-2", "transcripts", "exp1-main.jsonl")
	write(otherUser)
	outside := filepath.Join(t.TempDir(), "keep.txt")
	write(outside)
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(user, "transcripts", "exp1-main-linked")); err != nil {
		t.Fatal(err)
	}
	cleaner := RunArtifacts{Root: root}
	item := app.RunDeletion{TaskID: 1, ExplorationID: 1, TenantID: tenant, OwnerUserID: 1}
	for range 2 {
		if err := cleaner.CleanRunArtifacts(context.Background(), item); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range removed {
		if _, err := os.Stat(filepath.Join(user, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("artifact not reclaimed: %s (%v)", name, err)
		}
	}
	for _, name := range kept {
		if _, err := os.Stat(filepath.Join(user, name)); err != nil {
			t.Fatalf("other task affected: %s", name)
		}
	}
	for _, name := range []string{otherUser, outside} {
		if _, err := os.Stat(name); err != nil {
			t.Fatal("foreign artifact affected", err)
		}
	}
	item.TenantID = "../../outside"
	if err := cleaner.CleanRunArtifacts(context.Background(), item); !errors.Is(err, app.ErrInvalid) {
		t.Fatal("invalid owner path admitted")
	}
}
