package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	workbenchwiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/workbench"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"gorm.io/gorm"
)

func verifyCodeAuditLifecycle(t *testing.T, db *gorm.DB, tasks *airepo.TaskStore, facade *app.Facade, store workbenchwiring.WorkbenchStore, owner, other int, p *app.Project, input app.CreateRun) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	input.RequestID = uuid.NewString()
	run, err := facade.CreateRun(ctx, owner, p.ID, input)
	must(err)
	lease := uuid.NewString()
	task, err := tasks.ClaimMainChat(ctx, owner, run.TaskID, lease)
	must(err)
	scope := airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: assets.DefaultTenantID, UserID: owner, RunID: lease, WorkbenchKind: app.CodeAudit}
	must(store.RecordSourceRead(ctx, scope, "src/main.go", 1, 1))
	covered, err := store.SourceReadCovered(ctx, scope, "src/main.go", 1, 2)
	must(err)
	if covered {
		t.Fatal("gap accepted as reviewed source")
	}
	must(store.RecordSourceRead(ctx, scope, "src/main.go", 2, 2))
	covered, err = store.SourceReadCovered(ctx, scope, "src/main.go", 1, 2)
	must(err)
	if !covered {
		t.Fatal("adjacent successful reads not combined")
	}
	if _, err = facade.DeleteProject(ctx, owner, p.ID); !errors.Is(err, app.ErrProjectBusy) {
		t.Fatalf("deleted active chat project: %v", err)
	}
	if _, err = facade.DeleteProject(ctx, other, p.ID); !errors.Is(err, app.ErrNotFound) {
		t.Fatalf("foreign deletion accepted: %v", err)
	}
	must(tasks.ReleaseMainChat(ctx, owner, task.ID, lease))
	scope.RunID = uuid.NewString()
	_, err = tasks.ClaimMainChat(ctx, owner, task.ID, scope.RunID)
	must(err)
	covered, err = store.SourceReadCovered(ctx, scope, "src/main.go", 1, 2)
	must(err)
	if !covered {
		t.Fatal("new conversation turn forgot immutable-source read")
	}
	report, err := facade.Report(ctx, owner, p.ID, run.ID)
	must(err)
	if !strings.Contains(report.Markdown, "## 0. 授权声明") {
		t.Fatal("missing skill report")
	}
	if _, err = facade.Report(ctx, other, p.ID, run.ID); err == nil {
		t.Fatal("foreign report read")
	}
	must(tasks.ReleaseMainChat(ctx, owner, task.ID, scope.RunID))
	must(db.Exec(`UPDATE tenant_membership SET role='viewer' WHERE user_id=?`, owner).Error)
	if _, err = facade.DeleteProject(ctx, owner, p.ID); err == nil {
		t.Fatal("viewer deleted source")
	}
	must(db.Exec(`UPDATE tenant_membership SET role='analyst' WHERE user_id=?`, owner).Error)
	var priorRisks int64
	must(db.Raw(`SELECT count(*) FROM vulnerability WHERE asset_id=?`, p.AssetID).Scan(&priorRisks).Error)
	deleted, err := facade.DeleteProject(ctx, owner, p.ID)
	must(err)
	if deleted.Files < 1 || deleted.SourceBytes < 1 {
		t.Fatalf("source bytes not reclaimed: %+v", deleted)
	}
	var files, risks int64
	must(db.Raw(`SELECT count(*) FROM code_audit_file f JOIN code_audit_revision r ON r.id=f.revision_id WHERE r.project_id=?`, p.ID).Scan(&files).Error)
	must(db.Raw(`SELECT count(*) FROM vulnerability WHERE asset_id=?`, p.AssetID).Scan(&risks).Error)
	if files != 0 || risks != priorRisks {
		t.Fatal("source purge lost evidence or left file bytes", files, risks, priorRisks)
	}
	var retiredScans, retiredFindings int64
	must(db.Raw(`SELECT count(*) FROM code_audit_static_scan WHERE project_id=?`, p.ID).Scan(&retiredScans).Error)
	must(db.Raw(`SELECT count(*) FROM code_audit_static_finding WHERE fingerprint='retired-static-fixture'`).Scan(&retiredFindings).Error)
	if retiredScans != 0 || retiredFindings != 0 {
		t.Fatal("project deletion retained retired scanner evidence", retiredScans, retiredFindings)
	}
	if _, err = store.GetProject(ctx, owner, p.ID, false); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("deleted project still visible", err)
	}
	if _, err = tasks.GetTask(ctx, owner, task.ID); err == nil {
		t.Fatal("deleted project conversation still visible")
	}
	if _, err = facade.CreateRun(ctx, owner, p.ID, input); err == nil {
		t.Fatal("new run admitted after deletion")
	}
	if _, err = store.SourceFile(ctx, scope, "src/main.go"); err == nil {
		t.Fatal("source read admitted after deletion")
	}
}
