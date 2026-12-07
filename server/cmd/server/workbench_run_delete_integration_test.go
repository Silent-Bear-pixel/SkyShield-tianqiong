package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	artexdb "github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	workbenchwiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/workbench"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/workbench/infrastructure"
	"gorm.io/gorm"
)

func verifyCodeAuditRunDeletion(t *testing.T, db *gorm.DB, tasks *airepo.TaskStore, facade *app.Facade, store workbenchwiring.WorkbenchStore, connector *airuntime.TaskGraphConnector, owner, other int, project, foreign *app.Project, input app.CreateRun) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	before, err := facade.Overview(ctx, owner, project.ID, 1, 20)
	must(err)
	requests := map[string]string{}
	input.Conversation = true
	create := func(extra bool) (*app.Run, int64) {
		input.RequestID = uuid.NewString()
		run, err := facade.CreateRun(ctx, owner, project.ID, input)
		must(err)
		requests[run.ID] = input.RequestID
		lease := uuid.NewString()
		task, err := tasks.ClaimMainChat(ctx, owner, run.TaskID, lease)
		must(err)
		scope := airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: assets.DefaultTenantID, UserID: owner, RunID: lease, WorkbenchKind: app.CodeAudit, ExecutionMode: "main_chat"}
		if _, err := facade.DeleteRun(ctx, owner, project.ID, run.ID); !errors.Is(err, app.ErrRunBusy) {
			t.Fatalf("deleted active chat: %v", err)
		}
		source, err := store.SourceFile(ctx, scope, "src/main.go")
		must(err)
		must(store.RecordSourceRead(ctx, scope, "src/main.go", 1, 2))
		conn, err := connector.OpenForExecution(ctx, scope)
		must(err)
		defer conn.Close()
		graph := (&artexdb.DB{DB: conn}).Exploration(task.ExplorationID)
		classes := []string{"DELETE_SHARED"}
		if extra {
			classes = append(classes, "DELETE_EXCLUSIVE")
		}
		for _, class := range classes {
			evidence, err := app.PrepareEvidence(input.RevisionID, source, app.CodeFindingInput{Name: "删除测试发现", VulnClass: class, Severity: "high", Summary: "合成测试证据", Path: source.Path, StartLine: 1, EndLine: 2, Track: "DATAFLOW", Symbol: "query", EntryPoint: "GET /records", Trace: "request -> query", Recommendation: "绑定参数", Verification: "source_only", FindingReportFields: app.FindingReportFields{PoC: "```http\nGET /records HTTP/1.1\nHost: <TARGET_HOST>\n\n```"}})
			must(err)
			raw, _ := json.Marshal(evidence)
			_, err = graph.RecordFinding(ctx, artexdb.RecordFindingInput{TaskID: task.ID, Name: "删除测试发现", VulnClass: class, Severity: "high", Summary: "合成测试证据", Evidence: string(raw), Worker: "worker", AssetIDs: []int64{project.AssetID}})
			must(err)
		}
		_, err = conn.ExecContext(ctx, `UPDATE tianqiong_ai.findings SET report='private finding report' WHERE task_id=$1`, task.ID)
		must(err)
		_, err = conn.ExecContext(ctx, `INSERT INTO tianqiong_ai.activity(exploration_id,worker,kind,summary,detail) VALUES($1,'mainagent','text','private chat','private tool output')`, task.ExplorationID)
		must(err)
		must(db.Exec(`INSERT INTO code_audit_checkpoint(task_id,phase,status,summary) VALUES(?,'REPORT','reviewed','private full report')`, task.ID).Error)
		must(db.Exec(`INSERT INTO ai_llm_record(id,tenant_id,owner_user_id,task_id,exploration_id,status,sealed_payload) VALUES(?,?,?,?,?,'ok',?)`, uuid.NewString(), assets.DefaultTenantID, owner, task.ID, task.ExplorationID, []byte("private model payload")).Error)
		must(tasks.ReleaseMainChat(ctx, owner, task.ID, lease))
		return run, task.ExplorationID
	}
	keep, keepExp := create(false)
	remove, removeExp := create(true)
	if _, err = facade.DeleteRun(ctx, other, project.ID, remove.ID); !errors.Is(err, app.ErrNotFound) {
		t.Fatalf("foreign owner deleted task: %v", err)
	}
	if _, err = facade.DeleteRun(ctx, owner, foreign.ID, remove.ID); !errors.Is(err, app.ErrNotFound) {
		t.Fatalf("cross-project deletion: %v", err)
	}
	must(db.Exec(`UPDATE tenant_membership SET role='viewer' WHERE user_id=?`, owner).Error)
	if _, err = facade.DeleteRun(ctx, owner, project.ID, remove.ID); !errors.Is(err, app.ErrNotFound) {
		t.Fatalf("viewer deleted task: %v", err)
	}
	must(db.Exec(`UPDATE tenant_membership SET role='analyst' WHERE user_id=?`, owner).Error)
	// Deleted chat entries must still be removable from the source workbench.
	must(facade.DeleteConversation(ctx, owner, remove.TaskID))
	if _, err = facade.Report(ctx, owner, project.ID, remove.ID); err != nil {
		t.Fatal("chat deletion unexpectedly removed report", err)
	}
	root := t.TempDir()
	userRoot := filepath.Join(root, assets.DefaultTenantID, fmt.Sprintf("user-%d", owner))
	for _, exp := range []int64{keepExp, removeExp} {
		must(os.MkdirAll(filepath.Join(userRoot, "transcripts"), 0700))
		must(os.WriteFile(filepath.Join(userRoot, "transcripts", fmt.Sprintf("exp%d-main.jsonl", exp)), []byte("private transcript"), 0600))
	}
	oldCleanup := facade.RunCleanup
	defer func() { facade.RunCleanup = oldCleanup }()
	busy := true
	cleanup := &app.RunDeletionController{Store: store, Files: infra.RunArtifacts{Root: root}, Busy: func(int64) bool { return busy }}
	facade.RunCleanup = cleanup
	deleted, err := facade.DeleteRun(ctx, owner, project.ID, remove.ID)
	must(err)
	if deleted.Findings != 2 || !deleted.CleanupPending {
		t.Fatalf("unexpected deletion receipt: %+v", deleted)
	}
	for _, table := range []string{"ai_task", "workbench_run", "code_audit_source_read", "code_audit_checkpoint", "ai_llm_record", "ai_task_main_chat_run", "tianqiong_ai.findings", "tianqiong_ai.finding_cases"} {
		column := "task_id"
		if table == "ai_task" {
			column = "id"
		}
		var count int64
		must(db.Raw("SELECT count(*) FROM "+table+" WHERE "+column+"=?", remove.TaskID).Scan(&count).Error)
		if count != 0 {
			t.Fatalf("task data retained in %s", table)
		}
	}
	for _, table := range []string{"tianqiong_ai.explorations", "tianqiong_ai.exploration_nodes", "tianqiong_ai.activity", "tianqiong_ai.main_sessions"} {
		column := "exploration_id"
		if table == "tianqiong_ai.explorations" {
			column = "id"
		}
		var count int64
		must(db.Raw("SELECT count(*) FROM "+table+" WHERE "+column+"=?", removeExp).Scan(&count).Error)
		if count != 0 {
			t.Fatalf("graph data retained in %s", table)
		}
	}
	if _, err = facade.Report(ctx, owner, project.ID, remove.ID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("deleted report accessible", err)
	}
	if _, err = tasks.GetTask(ctx, owner, remove.TaskID); err == nil {
		t.Fatal("deleted task visible in AI workbench")
	}
	if _, err = store.GetRun(ctx, owner, project.ID, keep.ID); err != nil {
		t.Fatal("neighbor task removed", err)
	}
	var sourceCount int64
	must(db.Raw(`SELECT count(*) FROM code_audit_file WHERE revision_id=?`, input.RevisionID).Scan(&sourceCount).Error)
	if sourceCount < 1 {
		t.Fatal("source files removed")
	}
	after, err := facade.Overview(ctx, owner, project.ID, 1, 20)
	must(err)
	if after.RunCount != before.RunCount+1 || after.FindingCount != before.FindingCount+1 {
		t.Fatalf("incorrect overview after deletion: before=%+v after=%+v", before, after)
	}
	busy = false
	cleanup.Clean(ctx, &deleted)
	if deleted.CleanupPending {
		t.Fatal("local cleanup did not complete")
	}
	if _, err = os.Stat(filepath.Join(userRoot, "transcripts", fmt.Sprintf("exp%d-main.jsonl", removeExp))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("deleted transcript remains", err)
	}
	if _, err = os.Stat(filepath.Join(userRoot, "transcripts", fmt.Sprintf("exp%d-main.jsonl", keepExp))); err != nil {
		t.Fatal("neighbor transcript removed", err)
	}
	retry, err := facade.DeleteRun(ctx, owner, project.ID, remove.ID)
	must(err)
	if retry.Findings != 2 || retry.CleanupPending {
		t.Fatal("retry changed deletion receipt")
	}
	input.RequestID = requests[remove.ID]
	if _, err = facade.CreateRun(ctx, owner, project.ID, input); !errors.Is(err, app.ErrRunDeleted) {
		t.Fatalf("old creation request resurrected the deleted task: %v", err)
	}
	// A retained receipt cannot authorize a later transaction or another graph.
	must(db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`SELECT set_config('tianqiong.execution_mode','code_audit_delete',true),set_config('tianqiong.task_id',?,true),set_config('tianqiong.owner_user_id',?,true)`, fmt.Sprint(remove.TaskID), fmt.Sprint(owner)).Error; err != nil {
			return err
		}
		var allowed bool
		if err := tx.Raw(`SELECT public.tq_code_audit_purge_allowed('explorations',jsonb_build_object('id',?::bigint))`, removeExp).Scan(&allowed).Error; err != nil {
			return err
		}
		if allowed {
			t.Fatal("stale receipt authorized purge")
		}
		return nil
	}))
	_, err = facade.DeleteRun(ctx, owner, project.ID, keep.ID)
	must(err)
	after, err = facade.Overview(ctx, owner, project.ID, 1, 20)
	must(err)
	if after.FindingCount != before.FindingCount || after.RunCount != before.RunCount {
		t.Fatal("deleted task totals not restored")
	}
}
