package infogather

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/skill"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/aiwordlist"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	catalog "github.com/yyhuni/lunafox/server/internal/modules/catalog/domain"
)

type dictionaryCatalog []catalog.Wordlist

func (c dictionaryCatalog) List(ctx context.Context) ([]catalog.Wordlist, error) { return c, ctx.Err() }
func (c dictionaryCatalog) GetByResourceName(ctx context.Context, name string) (*catalog.Wordlist, error) {
	for _, w := range c {
		if w.ResourceName() == name {
			return &w, ctx.Err()
		}
	}
	return nil, fmt.Errorf("missing dictionary")
}

// The fixture reads the actual catalog snapshot through the tool-worker sandbox.
// It makes no network requests and cannot access the catalog's storage root.
func TestManagedDNSBruteReadsCatalogAndCustomDictionary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux sandbox required")
	}
	executable := filepath.Join(t.TempDir(), "worker")
	build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", executable, "./cmd/ai-tool-worker")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	t.Setenv("TIANQIONG_AI_TOOL_RUNNER", executable)
	tools := t.TempDir()
	fixture := `#!/usr/bin/python3
import json,sys
from pathlib import Path
a=sys.argv[1:]
if '-h' in a: print('dnsx -a -aaaa -json -resp');sys.exit(0)
if '-version' in a: print('fixture');sys.exit(0)
assert Path(a[a.index('-r')+1]).read_text()=='127.0.0.1\n'
records=[]
if '-w' in a:
 words=Path(a[a.index('-w')+1]).read_text().splitlines()
 domain=Path(a[a.index('-d')+1]).read_text().strip()
 records=[{'host':w+'.'+domain,'a':['192.0.2.1']} for w in words]
Path(a[a.index('-o')+1]).write_text('\n'.join(map(json.dumps,records)))
`
	if err := os.WriteFile(filepath.Join(tools, "dnsx"), []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIANQIONG_INFO_GATHER_TOOLS_DIR", tools)
	storage := t.TempDir()
	catalogItems := dictionaryCatalog{}
	for i, content := range []string{"default\n", "uploaded\n", "127.0.0.1\n"} {
		file := filepath.Join(storage, fmt.Sprintf("%d.txt", i+1))
		os.WriteFile(file, []byte(content), 0600)
		tags := []string{"default", "subdomain"}
		if i == 1 {
			tags = nil
		}
		if i == 2 {
			tags = []string{"default", "resolver"}
		}
		catalogItems = append(catalogItems, catalog.Wordlist{ID: i + 1, FileName: filepath.Base(file), FilePath: file, Tags: tags, FileSize: int64(len(content)), LineCount: 1, FileHash: fmt.Sprintf("%x", sha256.Sum256([]byte(content)))})
	}
	dataRoot := t.TempDir()
	workspace := filepath.Join(dataRoot, assets.DefaultTenantID, "user-1", "work")
	skillDir := filepath.Join(workspace, ".skills", "fixture")
	source, _ := filepath.Abs("../../../resources/skills/info-gath")
	if err := os.CopyFS(skillDir, os.DirFS(source)); err != nil {
		t.Fatal(err)
	}
	e := &SandboxExecutor{Root: dataRoot, Wordlists: &aiwordlist.Service{Source: catalogItems, StorageRoot: storage}, Resolve: func(context.Context, int, string) ([]skill.Skill, error) {
		return []skill.Skill{{Name: "info-gath", Dir: skillDir}}, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	target, _ := parseScope("example.test")
	for _, row := range []struct{ name, host string }{{"", "default.example.test"}, {"wordlists/2", "uploaded.example.test"}} {
		id := uuid.NewString()
		raw, coverage, err := e.ExecuteWordlistPhase(ctx, 1, id, target, "deep", "dns_brute", 5, false, PhaseWordlists{Wordlist: row.name}, nil)
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		if _, err := decodeEnvelope(raw, id, target, "deep"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), row.host) || !strings.Contains(string(coverage), `"dns_brute":"success"`) {
			t.Fatalf("missing results: %s %s", raw, coverage)
		}
		if _, err := os.Stat(filepath.Join(e.ArtifactDirectory(1, id), ".wordlists", "subdomain.json")); err != nil {
			t.Fatal(err)
		}
	}
}
