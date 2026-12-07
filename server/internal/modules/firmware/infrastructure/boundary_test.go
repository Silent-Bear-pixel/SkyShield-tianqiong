package infrastructure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

func TestStaticRequestsRejectHostAndRuntimeAccess(t *testing.T) {
	for _, in := range []app.ToolRequest{{Operation: "gdb"}, {Operation: "exec"}, {Operation: "read", Path: "/etc/shadow"}, {Operation: "read", Path: "../../secret"}, {Operation: "read", Path: ".private/checkpoints/secret"}, {Operation: "analyze_function", Format: "raw-binary", Architecture: "cortex-m", EntryPoint: "0x08000000"}} {
		if ValidateRequest(in) == nil {
			t.Fatalf("accepted %+v", in)
		}
	}
	if e := ValidateRequest(app.ToolRequest{Operation: "read", Path: "artifacts/known/etc/passwd"}); e != nil {
		t.Fatal(e)
	}
}

func TestRiscvConversionAndBackendSelection(t *testing.T) {
	in := app.ToolRequest{Operation: "prepare_program", Path: "artifacts/payload.bin", Architecture: "riscv32", BaseAddress: "0x23000000", EntryPoint: "0x23000000", InstructionSet: "rv32imafc", ABI: "ilp32f", Reason: "SDK-based load model; assumptions recorded"}
	if err := ValidateRequest(in); err != nil {
		t.Fatal(err)
	}
	for _, backend := range []string{"auto", "rea", "ghidra"} {
		query := in
		query.Operation, query.Format, query.Backend = "analyze_function", "raw-binary", backend
		if err := ValidateRequest(query); err != nil {
			t.Fatal(backend, err)
		}
	}
	for _, mutate := range []func(*app.ToolRequest){
		func(q *app.ToolRequest) { q.Reason = "" },
		func(q *app.ToolRequest) { q.BaseAddress = "0xNO" },
		func(q *app.ToolRequest) { q.EntryPoint = "0x10000000000000000" },
		func(q *app.ToolRequest) { q.Backend = "shell" },
		func(q *app.ToolRequest) { q.MemoryMap = []app.MemoryRegion{{Address: "0x42000000", Size: -1}} },
	} {
		bad := in
		mutate(&bad)
		if ValidateRequest(bad) == nil {
			t.Fatalf("accepted invalid model: %+v", bad)
		}
	}
}

func TestGenericProcessorModelsAndCarving(t *testing.T) {
	for _, language := range []string{"MIPS:BE:32:default", "ARM:LE:32:Cortex", "Xtensa:LE:32:default"} {
		in := app.ToolRequest{Operation: "prepare_program", LanguageID: language, CompilerSpecID: "default", BaseAddress: "0x1000", EntryPoint: "0x1000", Reason: "Test model"}
		if err := ValidateRequest(in); err != nil {
			t.Fatal(err)
		}
	}
	for _, op := range []string{"languages", "formats"} {
		if err := ValidateRequest(app.ToolRequest{Operation: op}); err != nil {
			t.Fatal(err)
		}
	}
	if err := ValidateRequest(app.ToolRequest{Operation: "carve", Offset: 256, Length: 4096}); err != nil {
		t.Fatal(err)
	}
	for _, length := range []int64{0, -1, 1<<30 + 1} {
		if ValidateRequest(app.ToolRequest{Operation: "carve", Length: length}) == nil {
			t.Fatal("invalid carve accepted")
		}
	}
}
func TestPolicyReplacesOtherWorkflowTools(t *testing.T) {
	p := &Policy{seen: map[string]bool{}}
	names := []string{"Bash", "Read", "WebFetch", "mcp__rea__gdb", "audit_workflow", "network_scan", "graph_overview"}
	base := []tool.CoreTool{}
	for _, name := range names {
		base = append(base, tool.Build(tool.Spec{Name: name}))
	}
	out := p.TransformTools(context.Background(), "worker", base)
	found := map[string]bool{}
	for _, v := range out {
		found[v.Name()] = true
	}
	for _, name := range names[:len(names)-1] {
		if found[name] {
			t.Fatal("leaked tool", name)
		}
	}
	for _, name := range []string{"graph_overview", "firmware_analyze", "firmware_workflow", "firmware_check", "firmware_report"} {
		if !found[name] {
			t.Fatal("missing", name)
		}
	}
}
func TestContainerQueueCancellationReleasesNoOtherTaskSlot(t *testing.T) {
	r := &ContainerRunner{}
	release, e := r.acquire(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = r.acquire(ctx); e != context.Canceled {
		t.Fatal("waiting parser ignored cancellation", e)
	}
	if len(r.slots) != 1 {
		t.Fatal("cancelled waiter released the active parser")
	}
	release()
	release, e = r.acquire(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	release()
}

func TestImageStorageStreamsHashesAndCleansCancelledUpload(t *testing.T) {
	s := ImageStorage{Root: t.TempDir()}
	project := uuid.NewString()
	data := []byte("firmware fixture")
	image, e := s.Put(context.Background(), project, bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	if image.Size != int64(len(data)) || image.SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatal("bad identity", image)
	}
	if e = s.Remove("../escape"); e == nil {
		t.Fatal("allowed escape")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = s.Put(ctx, project, bytes.NewReader(data)); e == nil {
		t.Fatal("cancel ignored")
	}
	entries, e := os.ReadDir(filepath.Join(s.Root, "images", project))
	if e != nil || len(entries) != 1 {
		t.Fatal("partial upload retained", entries, e)
	}
	if _, e = s.Put(context.Background(), project, bytes.NewReader(nil)); e == nil {
		t.Fatal("empty image accepted")
	}
}
