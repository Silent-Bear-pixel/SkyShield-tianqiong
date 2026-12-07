package infrastructure

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	app "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
)

func TestResourceArtifactsRespectOwnershipAndSymlinks(t *testing.T) {
	root := t.TempDir()
	tenant := uuid.NewString()
	id := uuid.NewString()
	user := filepath.Join(root, tenant, "user-1")
	put := func(name string) {
		t.Helper()
		p := filepath.Join(user, name)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte("proof"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	put("transcripts/exp7-main.jsonl")
	put("transcripts/exp7-main-s1.jsonl")
	put("transcripts/exp7-mainly.jsonl")
	put("transcripts/exp7-worker-1.jsonl")
	put("work/tasks/1/shared.txt")
	f := ResourceArtifacts{Root: root}
	item := app.DeletionReceipt{Kind: "task_conversation", TenantID: tenant, OwnerUserID: 1, TaskID: 1, ExplorationID: 7, ResourceID: "1"}
	if e := f.CleanResourceArtifacts(context.Background(), item); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"transcripts/exp7-mainly.jsonl", "transcripts/exp7-worker-1.jsonl", "work/tasks/1/shared.txt"} {
		if _, e := os.Stat(filepath.Join(user, p)); e != nil {
			t.Fatalf("shared files removed: %s %v", p, e)
		}
	}
	for _, p := range []string{"transcripts/exp7-main.jsonl", "transcripts/exp7-main-s1.jsonl"} {
		if _, e := os.Stat(filepath.Join(user, p)); !os.IsNotExist(e) {
			t.Fatalf("chat file remains: %s %v", p, e)
		}
	}
	outside := t.TempDir()
	if e := os.WriteFile(filepath.Join(outside, "keep"), []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(filepath.Join(user, "work", "sessions"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(outside, filepath.Join(user, "work", "sessions", id)); e != nil {
		t.Fatal(e)
	}
	item = app.DeletionReceipt{Kind: "conversation", TenantID: tenant, OwnerUserID: 1, ResourceID: id}
	if e := f.CleanResourceArtifacts(context.Background(), item); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(outside, "keep")); e != nil {
		t.Fatal("followed symlink", e)
	}
	if e := os.RemoveAll(filepath.Join(user, "work", "sessions")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(outside, filepath.Join(user, "work", "sessions")); e != nil {
		t.Fatal(e)
	}
	if e := f.CleanResourceArtifacts(context.Background(), item); e == nil {
		t.Fatal("accepted symlinked ancestor")
	}
}
