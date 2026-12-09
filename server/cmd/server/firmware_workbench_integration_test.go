package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	artexdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	wiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/firmware"
	serverdatabase "github.com/yyhuni/lunafox/server/internal/database"
	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/firmware/infrastructure"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestFirmwareWorkbenchPostgres(t *testing.T) {
	dsn := os.Getenv("SKYSHIELD_FIRMWARE_TEST_DSN")
	if dsn == "" {
		t.Skip("SKYSHIELD_FIRMWARE_TEST_DSN not configured")
	}
	db, e := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if e != nil {
		t.Fatal(e)
	}
	sqlDB, e := db.DB()
	if e != nil {
		t.Fatal(e)
	}
	defer sqlDB.Close()
	var dbName string
	if e = sqlDB.QueryRow("SELECT current_database()").Scan(&dbName); e != nil || !strings.HasPrefix(dbName, "skyshield_workbench_test_") {
		t.Fatal("isolated test database required", e)
	}
	oldFS, oldPath := serverdatabase.MigrationsFS, serverdatabase.MigrationsPath
	defer func() { serverdatabase.MigrationsFS, serverdatabase.MigrationsPath = oldFS, oldPath }()
	serverdatabase.MigrationsFS, serverdatabase.MigrationsPath = migrationsFS, "migrations"
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(serverdatabase.RunMigrations(sqlDB))
	must(serverdatabase.RunMigrations(sqlDB))
	ctx := context.Background()
	var owner, other, org int
	must(db.Raw(`INSERT INTO auth_user(username,password) VALUES(?,'unused') RETURNING id`, uuid.NewString()).Row().Scan(&owner))
	must(db.Raw(`INSERT INTO auth_user(username,password) VALUES(?,'unused') RETURNING id`, uuid.NewString()).Row().Scan(&other))
	must(db.Raw(`INSERT INTO organization(name) VALUES(?) RETURNING id`, uuid.NewString()).Row().Scan(&org))
	f := wiring.NewFirmwareApplicationService(db, t.TempDir())
	p, e := f.CreateProject(ctx, owner, app.CreateProject{DisplayName: "摄像头固件", OrganizationID: org})
	must(e)
	verifyFirmwareHTTP(t, f, owner, other, p.ID)
	if _, e = f.Store.GetProject(ctx, other, p.ID, false); e == nil {
		t.Fatal("cross-owner project read")
	}
	data := []byte("fixture firmware image\n")
	im, e := f.Upload(ctx, owner, p.ID, "camera.bin", bytes.NewReader(data))
	must(e)
	again, e := f.Upload(ctx, owner, p.ID, "renamed.bin", bytes.NewReader(data))
	must(e)
	if im.ID != again.ID {
		t.Fatal("image dedup failed")
	}
	if e = db.Exec(`UPDATE firmware_image SET size=size WHERE id=?`, im.ID).Error; e == nil {
		t.Fatal("mutable image")
	}
	input := app.CreateRun{ImageID: im.ID, RequestID: uuid.NewString(), Goal: "静态分析", Conversation: true}
	run, e := f.CreateRun(ctx, owner, p.ID, input)
	must(e)
	replay, e := f.CreateRun(ctx, owner, p.ID, input)
	must(e)
	if replay.ID != run.ID {
		t.Fatal("run retry duplicated")
	}
	altered := input
	altered.Goal = "different"
	if _, e = f.CreateRun(ctx, owner, p.ID, altered); e != app.ErrConflict {
		t.Fatal("idempotency mismatch", e)
	}
	otherProject, e := f.CreateProject(ctx, owner, app.CreateProject{DisplayName: "其他固件", OrganizationID: org})
	must(e)
	if _, e = f.CreateRun(ctx, owner, otherProject.ID, input); e == nil {
		t.Fatal("cross-project image binding")
	}
	tasks := airepo.NewTaskStore(db)
	lease := uuid.NewString()
	task, e := tasks.ClaimMainChat(ctx, owner, run.TaskID, lease)
	must(e)
	if task.MaxTurns != 0 || task.TimeoutSeconds != 0 || task.DeadlineAt != nil {
		t.Fatal("hidden task budget")
	}
	execution := airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: task.TenantID, UserID: owner, RunID: lease, WorkbenchKind: app.Kind, ExecutionMode: "main_chat"}
	// Upgrading the analysis contract must keep existing conversations usable.
	must(db.Exec(`UPDATE firmware_run SET baseline_version='iot-static-1.0' WHERE id=?`, run.ID).Error)
	if _, err := f.Store.Binding(ctx, execution); err != nil {
		t.Fatal("legacy audit cannot resume", err)
	}
	wrong := execution
	wrong.UserID = other
	if _, e = f.Store.Binding(ctx, wrong); e == nil {
		t.Fatal("cross-owner execution")
	}
	wrong = execution
	wrong.RunID = uuid.NewString()
	if _, e = f.Store.Binding(ctx, wrong); e == nil {
		t.Fatal("stale execution")
	}
	if e = f.Store.DeleteProject(ctx, owner, p.ID); e != app.ErrBusy {
		t.Fatal("deleted active project", e)
	}
	raw := json.RawMessage(`{"operation":"fixture","note":"static evidence","offset":42}`)
	ev, e := f.Store.SaveEvidence(ctx, execution, app.Evidence{Tool: "fixture", Status: "complete", TargetSHA256: im.SHA256, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Payload: raw})
	must(e)
	saved, e := f.Store.Evidence(ctx, owner, p.ID, run.ID, ev.ID)
	must(e)
	if saved.SHA256 != fmt.Sprintf("%x", sha256.Sum256(saved.Payload)) {
		t.Fatal("evidence bytes changed")
	}
	if e = db.Exec(`UPDATE firmware_evidence SET payload=payload WHERE id=?`, ev.ID).Error; e == nil {
		t.Fatal("mutable evidence")
	}
	if _, e = f.Store.Evidence(ctx, other, p.ID, run.ID, ev.ID); e == nil {
		t.Fatal("cross-owner evidence")
	}
	if e = f.Check(ctx, execution, app.CheckResult{CheckID: "OTA-03", Status: "pass", Reason: "verified", EvidenceIDs: []string{uuid.NewString()}}); e == nil {
		t.Fatal("invented evidence")
	}
	must(f.Store.SaveAnalysis(ctx, execution, app.Analysis{Architecture: "ARM（fixture）", SystemStructure: "rootfs", Limitations: "静态 fixture，不代表真实固件测试", EvidenceIDs: []string{ev.ID}}))
	if _, e = f.Report(ctx, execution); e == nil {
		t.Fatal("incomplete matrix report accepted")
	}
	for _, check := range app.Baseline {
		must(f.Check(ctx, execution, app.CheckResult{CheckID: check.ID, Status: "unknown", Reason: "测试 fixture 未提供该项所需材料", EvidenceIDs: []string{ev.ID}}))
	}
	if _, e = f.Report(ctx, execution); e == nil {
		t.Fatal("all-unknown checks bypassed memory review")
	}
	attempt, e := f.Store.SaveEvidence(ctx, execution, app.Evidence{Tool: "analyze_function", Status: "unavailable", TargetSHA256: im.SHA256, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Payload: raw})
	must(e)
	for _, surface := range app.MemorySurfaces {
		review := app.MemoryReview{SurfaceID: surface.ID, Status: "blocked", Coverage: "fixture input", Reason: "fixture has no recoverable code", Attempts: "analyze_function returned unavailable", Limitations: "requires actual image", EvidenceIDs: []string{attempt.ID}}
		must(f.Store.SaveMemoryReview(ctx, execution, review))
		forged := review
		forged.EvidenceIDs = []string{uuid.NewString()}
		if f.Store.SaveMemoryReview(ctx, execution, forged) == nil {
			t.Fatal("foreign review evidence accepted")
		}
	}
	must(f.Store.SaveAnalysis(ctx, execution, app.Analysis{Architecture: "ARM（fixture updated）", SystemStructure: "rootfs", Limitations: "fixture only", EvidenceIDs: []string{ev.ID}}))
	coverage, e := f.Store.Binding(ctx, execution)
	must(e)
	if len(app.PendingMemorySurfaces(coverage.Run.Analysis)) != 0 {
		t.Fatal("profile update erased coverage")
	}
	// Upgrade a pre-coverage run in place: preserve evidence, but revisit old
	// blocked surfaces now that independent disassembly is available.
	must(db.Exec(`UPDATE firmware_run SET analysis=analysis-'auditCoverage' WHERE id=?`, run.ID).Error)
	must(f.Store.EnsureCoverage(ctx, execution))
	resumed, err := f.Store.Binding(ctx, execution)
	must(err)
	if len(app.PendingMemorySurfaces(resumed.Run.Analysis)) != len(app.MemorySurfaces) {
		t.Fatal("legacy blocked surfaces silently counted as complete")
	}
	for _, review := range app.MemoryReviews(resumed.Run.Analysis) {
		must(f.Store.SaveMemoryReview(ctx, execution, review))
	}
	coverageEvidence := verifyFirmwareCoverage(t, f, execution, im.SHA256)
	verifyFirmwareReportHTTP(t, f, owner, other, p.ID, run.ID, false)
	connector, e := airuntime.NewTaskGraphConnector(dsn)
	must(e)
	connection, e := connector.OpenForExecution(ctx, execution)
	must(e)
	defer connection.Close()
	graph := (&artexdb.DB{DB: connection}).Exploration(task.ExplorationID)
	finding := app.Finding{Name: "fixture 风险", Category: "NET-03", Severity: "high", Confidence: "medium", Description: "示例帧长度风险", Cause: "长度上界缺失", Location: "fixture:42", Impact: "越界写候选", PoC: "待补充：仅 fixture，未执行", Recommendation: "校验边界", Verification: "runtime_required", RuntimeNotes: "需真实样本复核", EvidenceIDs: []string{ev.ID}}
	must(finding.Validate())
	proveAfterReport := verifyFirmwareLineage(t, f, execution, graph, db, finding)
	findings, e := f.Store.Findings(ctx, owner, p.ID, run.ID)
	must(e)
	if len(findings) != 1 {
		t.Fatal("firmware graph projection", findings)
	}
	var findingID int64
	must(db.Raw(`SELECT id FROM tianqiong_ai.findings WHERE task_id=? ORDER BY id LIMIT 1`, task.ID).Scan(&findingID).Error)
	if _, _, e = tasks.CreateFindingRetest(ctx, owner, findingID, ""); e != aiapp.ErrStaticAuditRetest {
		t.Fatal("firmware entered dynamic retester", e)
	}
	var inventory int64
	must(db.Raw(`SELECT count(*) FROM vulnerability WHERE asset_id=?`, p.AssetID).Scan(&inventory).Error)
	if inventory != 0 {
		t.Fatal("static findings leaked into shared inventory")
	}
	must(f.Store.SaveCoverage(ctx, execution, app.CoverageUpdate{Action: "finalize", Summary: "fixture 候选已逐项复核", Limitations: "仅验证持久化流程，真实材料不足", EvidenceIDs: []string{coverageEvidence}}))
	report, e := f.Report(ctx, execution)
	must(e)
	if !strings.Contains(report.Markdown, finding.Name) || !strings.Contains(report.Markdown, "## 6. 其他情况说明") {
		t.Fatal("invalid report")
	}
	verifyFirmwareReportHTTP(t, f, owner, other, p.ID, run.ID, true)
	verifyFirmwareFindingReportExport(t, f, tasks, execution, other, p.ID, run.ID, findingID)
	proveAfterReport()
	stale, e := f.Store.Binding(ctx, execution)
	must(e)
	must(f.Check(ctx, execution, app.CheckResult{CheckID: "HW-01", Status: "unknown", Reason: "新增局限"}))
	if e = f.Store.SaveReport(ctx, execution, stale.Run.Revision, "stale.md", "stale"); e == nil {
		t.Fatal("stale report accepted")
	}
	latest, e := f.Store.GetRun(ctx, owner, p.ID, run.ID)
	must(e)
	if latest.Report != "" {
		t.Fatal("updated evidence kept stale report")
	}
	policy, e := infra.Resolver(f)(ctx, execution)
	must(e)
	for _, tool := range policy.TransformTools(ctx, "worker", nil) {
		if tool.Name() == "network_scan" || tool.Name() == "audit_workflow" {
			t.Fatal("workflow leak")
		}
	}
	completed := false
	original := tool.Build(tool.Spec{Name: "goal_met", Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
		completed = true
		return tool.Text("done"), nil
	}})
	var finish tool.CoreTool
	for _, candidate := range policy.TransformTools(ctx, "planner", []tool.CoreTool{original}) {
		if candidate.Name() == "goal_met" {
			finish = candidate
		}
	}
	blocked, e := finish.Call(ctx, json.RawMessage(`{}`), nil)
	must(e)
	if completed || !blocked.IsError {
		t.Fatal("planner completed before the report was saved")
	}
	verifyFirmwareConversation(t, f, tasks, connector, execution, ev.ID)
	allowed, e := finish.Call(ctx, json.RawMessage(`{}`), nil)
	must(e)
	if !completed || allowed.IsError {
		t.Fatal("planner could not complete after saving the report")
	}
	must(f.Store.DeleteConversation(ctx, owner, task.ID))
	if _, e = f.Store.Binding(ctx, execution); e == nil {
		t.Fatal("stopped conversation kept write authority")
	}
	if _, e = tasks.ClaimMainChat(ctx, owner, task.ID, uuid.NewString()); e == nil {
		t.Fatal("deleted conversation reopened")
	}
	must(tasks.ReleaseMainChat(ctx, owner, task.ID, lease))
	must(f.Store.DeleteProject(ctx, owner, p.ID))
	if _, e = f.Store.GetRun(ctx, owner, p.ID, run.ID); e == nil {
		t.Fatal("deleted project remained readable")
	}
	verifyFirmwareOverview(t, db, f, dsn, owner, other, org)
	verifyFirmwareDeletion(t, db, dsn, owner, other, org)
}
