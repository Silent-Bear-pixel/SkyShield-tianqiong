package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

func verifyFirmwareCoverage(t *testing.T, f *app.Facade, execution airuntime.TaskExecution, imageHash string) string {
	t.Helper()
	ctx := context.Background()
	save := func(operation, payload string) app.Evidence {
		raw := json.RawMessage(payload)
		e, err := f.Store.SaveEvidence(ctx, execution, app.Evidence{Tool: operation, Status: "partial", TargetSHA256: imageHash, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Payload: raw})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	scan := save("triage", `{"request":{"operation":"triage","path":"firmware"},"items":[{"kind":"candidate","path":"firmware","category":"credential","label":"appSecret","offset":42}],"hasMore":false}`)
	b, err := f.Store.Binding(ctx, execution)
	if err != nil {
		t.Fatal(err)
	}
	work := app.Coverage(b.Run.Analysis).Pending()
	if len(work) != 1 || work[0].Kind != "candidate" {
		t.Fatalf("persisted pending work lost: %+v", work)
	}
	if _, err = f.Report(ctx, execution); err == nil {
		t.Fatal("full check matrix bypassed unreviewed candidate")
	}
	if _, err = f.PartialReport(ctx, execution, ""); err == nil {
		t.Fatal("checkpoint accepted no explanation")
	}
	checkpoint, err := f.PartialReport(ctx, execution, "保留已保存结论，候选赋值上下文尚未复核，继续时读取后判定")
	if err != nil || !strings.Contains(checkpoint.Markdown, "阶段结果记录（尚未最终复核）") || !strings.Contains(checkpoint.Markdown, "部分覆盖") {
		t.Fatal("pending candidate prevented truthful stage delivery", err)
	}
	b, err = f.Store.Binding(ctx, execution)
	if err != nil || b.Run.Report == "" || len(app.Coverage(b.Run.Analysis).Pending()) != 1 || app.Coverage(b.Run.Analysis).ValidateCompletion(b.Run.Revision) == nil {
		t.Fatal("partial report lost work or counted as complete", err)
	}
	if err = f.Store.EnsureCoverage(ctx, execution); err != nil {
		t.Fatal(err)
	}
	b, err = f.Store.Binding(ctx, execution)
	if err != nil || b.Run.Report != "" || app.Coverage(b.Run.Analysis).Review != nil || len(app.Coverage(b.Run.Analysis).Pending()) != 1 {
		t.Fatal("continuing a checkpoint failed to preserve/reopen work", err)
	}
	if _, err = f.Report(ctx, execution); err == nil {
		t.Fatal("checkpoint bypassed final checks after resuming")
	}
	in := app.CoverageUpdate{Action: "review", IDs: []string{work[0].ID}, Status: "false_positive", Summary: "fixture 文本是示例占位符", Limitations: "仅该赋值上下文；不能推断凭证扫描覆盖所有编码", EvidenceIDs: []string{scan.ID}}
	if f.Store.SaveCoverage(ctx, execution, in) == nil {
		t.Fatal("scan alone closed credential review")
	}
	read := save("read", `{"request":{"operation":"read","path":"firmware","offset":0},"content":"appSecret=fixture-placeholder, documented sample"}`)
	in.EvidenceIDs = []string{uuid.NewString()}
	if f.Store.SaveCoverage(ctx, execution, in) == nil {
		t.Fatal("foreign evidence closed review")
	}
	in.EvidenceIDs = []string{read.ID}
	if err = f.Store.SaveCoverage(ctx, execution, in); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Report(ctx, execution); err == nil {
		t.Fatal("missing final review accepted")
	}
	return read.ID
}
