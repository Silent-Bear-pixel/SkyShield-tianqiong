package aiwordlist

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/tool"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	catalog "github.com/yyhuni/lunafox/server/internal/modules/catalog/domain"
)

type memorySource struct{ items []catalog.Wordlist }

func (s *memorySource) List(ctx context.Context) ([]catalog.Wordlist, error) {
	return s.items, ctx.Err()
}
func (s *memorySource) GetByResourceName(ctx context.Context, name string) (*catalog.Wordlist, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, w := range s.items {
		if w.ResourceName() == name {
			return &w, nil
		}
	}
	return nil, errors.New("字典不存在")
}

func fixture(t *testing.T) (*Service, *memorySource, *os.Root) {
	t.Helper()
	storage := t.TempDir()
	source := &memorySource{}
	for i, content := range []string{"www\napi\n", "custom\ninternal\n", "127.0.0.1\n"} {
		name := fmt.Sprintf("dictionary-%d.txt", i+1)
		path := filepath.Join(storage, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		tags := []string{}
		if i == 0 {
			tags = []string{"default", "subdomain"}
		}
		if i == 2 {
			tags = []string{"default", "resolver"}
		}
		source.items = append(source.items, catalog.Wordlist{ID: i + 1, FileName: name, FilePath: path, Tags: tags, FileSize: int64(len(content)), LineCount: strings.Count(content, "\n"), FileHash: fmt.Sprintf("%x", sha256.Sum256([]byte(content)))})
	}
	workspace, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { workspace.Close() })
	return &Service{Source: source, StorageRoot: storage}, source, workspace
}

func TestDefaultAndUntaggedUploadSurviveRelocation(t *testing.T) {
	s, source, workspace := fixture(t)
	ctx := context.Background()
	list, err := s.List(ctx, "")
	if err != nil || len(list) != 3 {
		t.Fatalf("catalog=%+v err=%v", list, err)
	}
	prepared, err := s.Prepare(ctx, workspace, "subdomain", "")
	if err != nil || prepared.Name != "wordlists/1" {
		t.Fatalf("default=%+v %v", prepared, err)
	}
	// The application data directory can move; no installation root is baked in.
	moved := filepath.Join(t.TempDir(), "moved application data")
	if err := os.Rename(s.StorageRoot, moved); err != nil {
		t.Fatal(err)
	}
	s.StorageRoot = moved
	for i := range source.items {
		source.items[i].FilePath = filepath.Join(moved, source.items[i].FileName)
	}
	custom, err := s.Prepare(ctx, workspace, "subdomain", "wordlists/2")
	if err != nil || custom.Environment != "RECON_DNS_WORDLIST" {
		t.Fatalf("custom=%+v %v", custom, err)
	}
	got, err := os.ReadFile(custom.Path)
	if err != nil || string(got) != "custom\ninternal\n" {
		t.Fatalf("snapshot=%q %v", got, err)
	}
	var selector Prepared
	raw, err := workspace.ReadFile(".wordlists/subdomain.json")
	if err != nil || json.Unmarshal(raw, &selector) != nil || selector.Name != "wordlists/2" {
		t.Fatalf("selector=%s %v", raw, err)
	}
	if err := os.Remove(source.items[1].FilePath); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(custom.Path); err != nil || string(got) != "custom\ninternal\n" {
		t.Fatalf("catalog deletion mutated snapshot: %q %v", got, err)
	}
}

func TestRejectMissingAmbiguousChangedAndEscapingDictionaries(t *testing.T) {
	for _, name := range []string{"missing", "ambiguous", "changed", "escape", "symlink", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			s, source, workspace := fixture(t)
			ctx := context.Background()
			switch name {
			case "missing":
				os.Remove(source.items[0].FilePath)
			case "ambiguous":
				source.items[1].Tags = []string{"default", "subdomain"}
			case "changed":
				os.WriteFile(source.items[0].FilePath, []byte("changed\n"), 0600)
			case "escape":
				source.items[0].FilePath = filepath.Join(t.TempDir(), "secret")
			case "symlink":
				os.Remove(source.items[0].FilePath)
				os.Symlink(source.items[1].FilePath, source.items[0].FilePath)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := s.Prepare(ctx, workspace, "subdomain", ""); err == nil {
				t.Fatal("accepted invalid dictionary")
			}
			if _, err := workspace.Stat(".wordlists/subdomain.json"); !os.IsNotExist(err) {
				t.Fatalf("published invalid selector: %v", err)
			}
		})
	}
}

func TestToolPreparesOnlyInsideOwningUserWorkspace(t *testing.T) {
	s, _, _ := fixture(t)
	aiRoot := t.TempDir()
	work := filepath.Join(aiRoot, assets.DefaultTenantID, "user-1", "work")
	session := filepath.Join(work, "sessions", "conversation")
	if err := os.MkdirAll(session, 0700); err != nil {
		t.Fatal(err)
	}
	prepare := s.Tools(aiRoot, 1)[1]
	input := json.RawMessage(`{"purpose":"subdomain","name":"wordlists/2"}`)
	result, err := prepare.Call(context.Background(), input, &tool.ToolContext{WorkingDir: session})
	if err != nil || result.IsError {
		t.Fatalf("prepare: %v %s", err, result.Flatten())
	}
	for _, dir := range []string{t.TempDir(), filepath.Join(work, "escape")} {
		if strings.HasPrefix(dir, work) {
			os.Symlink(t.TempDir(), dir)
		}
		result, err = prepare.Call(context.Background(), input, &tool.ToolContext{WorkingDir: dir})
		if err != nil || !result.IsError {
			t.Fatalf("workspace escape accepted: %v %s", err, result.Flatten())
		}
	}
}
