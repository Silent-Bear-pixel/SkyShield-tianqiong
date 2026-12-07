package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	artexdb "github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	wiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/firmware"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/firmware/infrastructure"
	"gorm.io/gorm"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func verifyFirmwareDeletion(t *testing.T, db *gorm.DB, dsn string, owner, other, org int) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root, airoot := t.TempDir(), t.TempDir()
	t.Setenv("SKYSHIELD_FIRMWARE_DATA_DIR", root)
	f := wiring.NewFirmwareApplicationService(db, airoot)
	p, err := f.CreateProject(ctx, owner, app.CreateProject{DisplayName: "deletion fixture", OrganizationID: org})
	must(err)
	image, err := f.Upload(ctx, owner, p.ID, "firmware.bin", bytes.NewBufferString("synthetic firmware"))
	must(err)
	tasks := airepo.NewTaskStore(db)
	connector, err := airuntime.NewTaskGraphConnector(dsn)
	must(err)
	input := app.CreateRun{ImageID: image.ID, Goal: "静态测试", Conversation: true, RequestID: uuid.NewString()}
	create := func() (*app.Run, int64) {
		input.RequestID = uuid.NewString()
		run, err := f.CreateRun(ctx, owner, p.ID, input)
		must(err)
		lease := uuid.NewString()
		task, err := tasks.ClaimMainChat(ctx, owner, run.TaskID, lease)
		must(err)
		if _, err = f.DeleteTask(ctx, owner, task.ID); !errors.Is(err, app.ErrBusy) {
			t.Fatal("live chat deletion", err)
		}
		g, err := tasks.ReadTaskGraph(ctx, owner, task.ID)
		must(err)
		if g.Execution.State != "running" {
			t.Fatal("chat lifecycle", g.Execution)
		}
		execution := airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: task.TenantID, UserID: owner, RunID: lease, WorkbenchKind: app.Kind, ExecutionMode: "main_chat"}
		raw := json.RawMessage(`{"synthetic":true}`)
		ev, err := f.Store.SaveEvidence(ctx, execution, app.Evidence{Tool: "fixture", Status: "complete", TargetSHA256: image.SHA256, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Payload: raw})
		must(err)
		must(f.Check(ctx, execution, app.CheckResult{CheckID: "HW-01", Status: "unknown", Reason: "test", EvidenceIDs: []string{ev.ID}}))
		conn, err := connector.OpenForExecution(ctx, execution)
		must(err)
		graph := (&artexdb.DB{DB: conn}).Exploration(task.ExplorationID)
		finding := app.Finding{Name: "cleanup fixture", Category: "HW-01", Severity: "high", EvidenceIDs: []string{ev.ID}}
		evidence, _ := json.Marshal(map[string]any{"kind": "firmware_audit", "runId": run.ID, "finding": finding})
		_, err = graph.RecordFinding(ctx, artexdb.RecordFindingInput{TaskID: task.ID, Name: finding.Name, VulnClass: "fixture", Severity: "high", Summary: "fixture", Evidence: string(evidence), Worker: "mainagent", AssetIDs: []int64{p.AssetID}})
		must(err)
		_, err = conn.ExecContext(ctx, `INSERT INTO tianqiong_ai.activity(exploration_id,worker,kind,summary) VALUES($1,'mainagent','assistant_message','fixture completed')`, task.ExplorationID)
		must(err)
		must(conn.Close())
		must(tasks.ReleaseMainChat(ctx, owner, task.ID, lease))
		g, err = tasks.ReadTaskGraph(ctx, owner, task.ID)
		must(err)
		if g.Execution.State != "ended" {
			t.Fatal("completed chat shown pending", g.Execution)
		}
		must(db.Exec(`INSERT INTO ai_llm_record(id,tenant_id,owner_user_id,task_id,exploration_id,status,sealed_payload) VALUES(?,?,?,?,?,'ok',?)`, uuid.NewString(), assets.DefaultTenantID, owner, task.ID, task.ExplorationID, []byte("private model payload")).Error)
		for _, path := range []string{filepath.Join(root, "runs", run.ID, "ghidra", "project.gpr"), filepath.Join(root, "runs", run.ID, "unpacked", "payload"), filepath.Join(airoot, assets.DefaultTenantID, fmt.Sprintf("user-%d", owner), "transcripts", fmt.Sprintf("exp%d-main.jsonl", task.ExplorationID)), filepath.Join(airoot, assets.DefaultTenantID, fmt.Sprintf("user-%d", owner), "work", "tasks", fmt.Sprint(task.ID), "result")} {
			must(os.MkdirAll(filepath.Dir(path), 0700))
			must(os.WriteFile(path, []byte("fixture"), 0600))
		}
		return run, task.ExplorationID
	}
	keep, _ := create()
	remove, exp := create()
	removedRequest := input.RequestID
	if _, err = f.DeleteTask(ctx, other, remove.TaskID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("foreign delete", err)
	}
	must(db.Exec(`UPDATE tenant_membership SET role='viewer' WHERE user_id=?`, owner).Error)
	if _, err = f.DeleteTask(ctx, owner, remove.TaskID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("viewer delete", err)
	}
	must(db.Exec(`UPDATE tenant_membership SET role='analyst' WHERE user_id=?`, owner).Error)
	must(db.Exec(`UPDATE ai_task SET queued=true WHERE id=?`, keep.TaskID).Error)
	if _, err = f.DeleteProject(ctx, owner, p.ID); !errors.Is(err, app.ErrBusy) {
		t.Fatal("queued project deleted", err)
	}
	if _, err = f.Store.GetRun(ctx, owner, p.ID, remove.ID); err != nil {
		t.Fatal("partial project deletion", err)
	}
	must(db.Exec(`UPDATE ai_task SET queued=false WHERE id=?`, keep.TaskID).Error)
	must(f.Store.DeleteConversation(ctx, owner, remove.TaskID))
	f.Cleanup.Busy = func(id int64) bool { return id == remove.TaskID }
	result, err := f.DeleteTask(ctx, owner, remove.TaskID)
	must(err)
	if !result.CleanupPending {
		t.Fatal("active writer ignored")
	}
	for _, table := range []string{"firmware_run", "ai_llm_record", "tianqiong_ai.findings", "tianqiong_ai.finding_cases"} {
		var n int64
		must(db.Raw("SELECT count(*) FROM "+table+" WHERE task_id=?", remove.TaskID).Scan(&n).Error)
		if n != 0 {
			t.Fatal("payload remains", table)
		}
	}
	for _, table := range []string{"firmware_evidence", "firmware_check", "firmware_finding"} {
		var n int64
		must(db.Raw("SELECT count(*) FROM "+table+" WHERE run_id=?", remove.ID).Scan(&n).Error)
		if n != 0 {
			t.Fatal("run payload remains", table)
		}
	}
	var n int64
	must(db.Raw(`SELECT count(*) FROM tianqiong_ai.activity WHERE exploration_id=?`, exp).Scan(&n).Error)
	if n != 0 {
		t.Fatal("activity remains")
	}
	if _, err = tasks.GetTask(ctx, owner, remove.TaskID); err == nil {
		t.Fatal("deleted task visible")
	}
	if _, err = f.CreateRun(ctx, owner, p.ID, app.CreateRun{ImageID: image.ID, Goal: input.Goal, Conversation: true, RequestID: removedRequest}); !errors.Is(err, app.ErrDeleted) {
		t.Fatal("resurrected request", err)
	}
	// A new controller (as on restart) resumes a receipt and tolerates repeated deletion.
	restarted := &app.DeletionController{Store: f.Store, Files: infra.DeletionArtifacts{Root: root, AIRoot: airoot}}
	restarted.Clean(ctx, &result)
	if result.CleanupPending {
		t.Fatal("cleanup not completed")
	}
	if _, err = os.Stat(filepath.Join(root, "runs", remove.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unpacked/reverse files remain", err)
	}
	if _, err = os.Stat(filepath.Join(root, "runs", keep.ID)); err != nil {
		t.Fatal("neighbor files removed", err)
	}
	if _, err = os.Stat(filepath.Join(root, image.StorageKey)); err != nil {
		t.Fatal("shared firmware removed", err)
	}
	retry, err := f.DeleteTask(ctx, owner, remove.TaskID)
	must(err)
	if retry.CleanupPending {
		t.Fatal("retry lost receipt")
	}
	must(db.Transaction(func(tx *gorm.DB) error {
		must(tx.Exec(`SELECT set_config('tianqiong.execution_mode','firmware_delete',true),set_config('tianqiong.task_id',?,true),set_config('tianqiong.owner_user_id',?,true)`, fmt.Sprint(remove.TaskID), fmt.Sprint(owner)).Error)
		var allowed bool
		must(tx.Raw(`SELECT public.tq_code_audit_purge_allowed('explorations',jsonb_build_object('id',?::bigint))`, exp).Scan(&allowed).Error)
		if allowed {
			t.Fatal("old receipt authorizes new purge")
		}
		return nil
	}))
	f.Cleanup = restarted
	finishUpload := f.Cleanup.BeginUpload(p.ID)
	result, err = f.DeleteProject(ctx, owner, p.ID)
	must(err)
	if !result.CleanupPending {
		t.Fatal("upload cleanup raced")
	}
	finishUpload()
	// Background reconciliation finishes after the writer releases, without an API retry.
	jobCtx, cancel := context.WithCancel(ctx)
	restarted.Start(jobCtx)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var count int
		must(db.Raw(`SELECT count(*) FROM firmware_deletion WHERE project_id=? AND files_cleaned_at IS NULL`, p.ID).Scan(&count).Error)
		if count == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	must(restarted.Wait(ctx))
	retry, err = f.DeleteProject(ctx, owner, p.ID)
	must(err)
	if retry.CleanupPending {
		t.Fatal("project cleanup pending after retry")
	}
	for _, path := range []string{filepath.Join(root, "images", p.ID), filepath.Join(root, "runs", keep.ID)} {
		if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("project files remain", path, err)
		}
	}
	must(db.Raw(`SELECT count(*) FROM firmware_image WHERE project_id=?`, p.ID).Scan(&n).Error)
	if n != 0 {
		t.Fatal("images remain")
	}
	verifyFirmwareDeletionHTTP(t, f, owner, other, p.ID, remove.ID, remove.TaskID)
}
