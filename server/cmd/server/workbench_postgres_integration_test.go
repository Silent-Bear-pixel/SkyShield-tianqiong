package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	artexdb "github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	workbenchwiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/workbench"
	serverdatabase "github.com/yyhuni/lunafox/server/internal/database"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	assetapp "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	assetrepo "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/workbench/infrastructure"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestSecurityWorkbenchPostgres(t *testing.T) {
	dsn := os.Getenv("SKYSHIELD_WORKBENCH_TEST_DSN")
	if dsn == "" {
		t.Skip("SKYSHIELD_WORKBENCH_TEST_DSN is not configured")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	var dbName string
	if err = sqlDB.QueryRow("SELECT current_database()").Scan(&dbName); err != nil || !strings.HasPrefix(dbName, "skyshield_workbench_test_") {
		t.Fatal("requires isolated workbench test database", err)
	}
	oldFS, oldPath := serverdatabase.MigrationsFS, serverdatabase.MigrationsPath
	defer func() { serverdatabase.MigrationsFS, serverdatabase.MigrationsPath = oldFS, oldPath }()
	serverdatabase.MigrationsFS, serverdatabase.MigrationsPath = migrationsFS, "migrations"
	if err = serverdatabase.RunMigrations(sqlDB); err != nil {
		t.Fatal(err)
	}
	if err = serverdatabase.RunMigrations(sqlDB); err != nil {
		t.Fatal("migration replay", err)
	}
	ctx := context.Background()
	store := workbenchwiring.NewWorkbenchStoreAdapter(db)
	facade := &app.Facade{Store: store, SkillDigest: infra.SkillDigest()}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var owner, other, org int
	must(db.Raw(`INSERT INTO auth_user(username,password) VALUES(?,'unused') RETURNING id`, uuid.NewString()).Row().Scan(&owner))
	must(db.Raw(`INSERT INTO auth_user(username,password) VALUES(?,'unused') RETURNING id`, uuid.NewString()).Row().Scan(&other))
	must(db.Raw(`INSERT INTO organization(name) VALUES(?) RETURNING id`, uuid.NewString()).Row().Scan(&org))
	p, err := facade.CreateProject(ctx, owner, app.CreateProject{DisplayName: "订单代码", OrganizationID: org})
	must(err)
	if _, err = store.GetProject(ctx, other, p.ID, false); err == nil {
		t.Fatal("another owner read project")
	}
	var attributed int
	must(db.Raw(`SELECT count(*) FROM asset_observation WHERE asset_id=? AND organization_id=?`, p.AssetID, org).Row().Scan(&attributed))
	if attributed != 1 {
		t.Fatal("asset attribution missing")
	}
	assets, err := assetrepo.NewAssetRegistryStore(db).ListAssets(ctx, assetapp.AssetQuery{TenantID: assetapp.DefaultTenantID, OrganizationID: org, AssetType: "app", Limit: 20})
	must(err)
	if len(assets) != 1 || assets[0].ID != p.AssetID || len(assets[0].Organizations) != 1 || assets[0].Organizations[0].ID != org {
		t.Fatalf("project asset missing from organization inventory: %+v", assets)
	}
	// NULL must not bypass the provenance CHECK for targetless inventory rows.
	for _, fields := range []struct {
		kind, fingerprint any
	}{{nil, nil}, {"code_audit", nil}, {nil, strings.Repeat("a", 64)}} {
		if err := db.Exec(`INSERT INTO vulnerability(asset_id,organization_id,workbench_kind,workbench_fingerprint,url,vuln_type,severity,source) VALUES(?,?,?,?,?,'test','info','code_audit')`, p.AssetID, org, fields.kind, fields.fingerprint, "code://invalid").Error; err == nil {
			t.Fatal("targetless vulnerability accepted incomplete provenance")
		}
	}
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	file, _ := writer.Create("src/main.go")
	_, _ = file.Write([]byte("request\nquery(request)\n"))
	large, _ := writer.Create("pom.xml")
	_, _ = large.Write([]byte(strings.Repeat("<property>fixture</property>\n", 500)))
	must(writer.Close())
	revision, err := facade.Upload(ctx, owner, p.ID, "code.zip", buf.Bytes())
	must(err)
	replay, err := facade.Upload(ctx, owner, p.ID, "renamed.zip", buf.Bytes())
	must(err)
	if replay.ID != revision.ID {
		t.Fatal("duplicate revision")
	}
	if err = db.Exec(`UPDATE code_audit_file SET content=content WHERE revision_id=?`, revision.ID).Error; err == nil {
		t.Fatal("source mutable")
	}
	in := app.CreateRun{RevisionID: revision.ID, RequestID: uuid.NewString(), Goal: "审计代码", WorkerCount: 1, MaxTurns: 0, TimeoutSeconds: 0}
	// Race the initial creation, not merely reads of an already-created receipt.
	type runResult struct {
		run *app.Run
		err error
	}
	results := make(chan runResult, 6)
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			item, e := facade.CreateRun(ctx, owner, p.ID, in)
			results <- runResult{item, e}
		}()
	}
	wg.Wait()
	close(results)
	var run *app.Run
	for result := range results {
		must(result.err)
		if run != nil && result.run.TaskID != run.TaskID {
			t.Fatal("concurrent creation duplicated the audit task")
		}
		run = result.run
	}
	repeat, err := facade.CreateRun(ctx, owner, p.ID, in)
	must(err)
	if repeat.TaskID != run.TaskID {
		t.Fatal("idempotency created duplicate task")
	}
	in.Goal = "different"
	if _, err = facade.CreateRun(ctx, owner, p.ID, in); err != app.ErrConflict {
		t.Fatalf("idempotency conflict %v", err)
	}
	in.Goal = "审计代码"
	foreign, err := facade.CreateProject(ctx, owner, app.CreateProject{DisplayName: "另一个项目", OrganizationID: org})
	must(err)
	in.RequestID = uuid.NewString()
	if _, err = facade.CreateRun(ctx, owner, foreign.ID, in); err == nil {
		t.Fatal("cross-project revision accepted")
	}
	tasks := airepo.NewTaskStore(db)
	_, err = tasks.ControlTask(ctx, owner, run.TaskID, "start", false)
	must(err)
	task, err := tasks.ClaimTask(ctx, uuid.NewString())
	must(err)
	if task == nil || task.ID != run.TaskID || task.WorkbenchKind != "code_audit" {
		t.Fatalf("wrong claim %+v", task)
	}
	task, err = tasks.StampTaskStart(ctx, task)
	must(err)
	if task.MaxTurns != 0 || task.TimeoutSeconds != 0 || task.DeadlineAt != nil {
		t.Fatalf("unlimited audit acquired a hidden limit: %+v", task)
	}
	execution := airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: task.TenantID, UserID: owner, RunID: task.ActiveRun, WorkbenchKind: task.WorkbenchKind}
	policy, err := infra.Resolver(store)(ctx, execution)
	must(err)
	if policy == nil {
		t.Fatal("no static profile")
	}
	source, err := store.SourceFile(ctx, execution, "src/main.go")
	must(err)
	wrong := execution
	wrong.UserID = other
	if _, err = store.SourceFile(ctx, wrong, "src/main.go"); err == nil {
		t.Fatal("cross-owner source read")
	}
	wrong = execution
	wrong.RunID = uuid.NewString()
	if _, err = store.SourceFile(ctx, wrong, "src/main.go"); err == nil {
		t.Fatal("stale execution read")
	}
	evidence, err := app.PrepareEvidence(revision.ID, source, app.CodeFindingInput{Name: "不安全查询", VulnClass: "SQLI", Severity: "high", Summary: "参数未经绑定", Path: source.Path, StartLine: 2, EndLine: 2, Track: "DATAFLOW", Symbol: "query", EntryPoint: "GET /orders", Trace: "request 到 SQL", Recommendation: "绑定参数", Verification: "source_only"})
	must(err)
	raw, _ := json.Marshal(evidence)
	connector, err := airuntime.NewTaskGraphConnector(dsn)
	must(err)
	connection, err := connector.OpenForExecution(ctx, execution)
	must(err)
	defer connection.Close()
	graph := (&artexdb.DB{DB: connection}).Exploration(task.ExplorationID)
	findingInput := artexdb.RecordFindingInput{TaskID: task.ID, Name: "不安全查询", VulnClass: "SQLI", Severity: "high", Summary: "参数未经绑定", Evidence: string(raw), Worker: "worker", AssetIDs: []int64{p.AssetID}}
	oldProjector, err := migrationsFS.ReadFile("migrations/000089_code_audit_project_findings.down.sql")
	must(err)
	newProjector, err := migrationsFS.ReadFile("migrations/000089_code_audit_project_findings.up.sql")
	must(err)
	must(db.Exec(string(oldProjector)).Error)
	defer func() { db.Exec(string(newProjector)) }()
	_, err = graph.RecordFinding(ctx, findingInput)
	must(err)
	_, err = graph.RecordFinding(ctx, findingInput)
	must(err)
	intent, err := graph.AddIntent(map[string]any{"summary": "transaction fixture"}, 5, nil, "test")
	must(err)
	var beforeNodes, afterNodes int
	must(db.Raw(`SELECT count(*) FROM tianqiong_ai.exploration_nodes WHERE exploration_id=?`, task.ExplorationID).Scan(&beforeNodes).Error)
	invalidFinding := findingInput
	invalidFinding.IntentID = intent
	invalidFinding.FactIDs = []int64{intent} // an intent is not a supporting fact
	invalidFinding.SupportingFact = &artexdb.FindingFact{Summary: "actual source excerpt", Detail: evidence.Snippet, Evidence: "fixture:2", Confidence: "observed"}
	if _, err = graph.RecordFinding(ctx, invalidFinding); err == nil {
		t.Fatal("invalid evidence relation accepted")
	}
	must(db.Raw(`SELECT count(*) FROM tianqiong_ai.exploration_nodes WHERE exploration_id=?`, task.ExplorationID).Scan(&afterNodes).Error)
	if afterNodes != beforeNodes {
		t.Fatal("failed finding left an orphan source fact")
	}
	findings, total, err := store.ListFindings(ctx, owner, p.ID, run.ID, 1, 20)
	must(err)
	if total != 1 || len(findings) != 1 || findings[0].VulnerabilityID != nil {
		t.Fatalf("project finding not deduplicated %+v total=%d", findings, total)
	}
	var historicalRiskID int
	must(db.Raw(`SELECT vulnerability_id FROM workbench_finding_occurrence WHERE finding_id=?`, findings[0].ID).Row().Scan(&historicalRiskID))
	must(db.Exec(string(newProjector)).Error)
	verifyCodeAuditInventoryIsolation(t, db, historicalRiskID, org, p.AssetID)
	must(tasks.FinishTask(ctx, task, "done", ""))
	// Repeat across runs: two retained occurrences, one unique project finding with the latest severity.
	in.RequestID = uuid.NewString()
	second, err := facade.CreateRun(ctx, owner, p.ID, in)
	must(err)
	_, err = tasks.ControlTask(ctx, owner, second.TaskID, "start", false)
	must(err)
	next, err := tasks.ClaimTask(ctx, uuid.NewString())
	must(err)
	next, err = tasks.StampTaskStart(ctx, next)
	must(err)
	secondExec := airuntime.TaskExecution{ID: next.ID, ExplorationID: next.ExplorationID, TenantID: assetapp.DefaultTenantID, UserID: owner, RunID: next.ActiveRun, WorkbenchKind: "code_audit"}
	secondDB, err := connector.OpenForExecution(ctx, secondExec)
	must(err)
	defer secondDB.Close()
	findingInput.TaskID = next.ID
	findingInput.Severity = "critical"
	_, err = (&artexdb.DB{DB: secondDB}).Exploration(next.ExplorationID).RecordFinding(ctx, findingInput)
	must(err)
	secondFindings, _, err := store.ListFindings(ctx, owner, p.ID, second.ID, 1, 20)
	must(err)
	if len(secondFindings) != 1 || secondFindings[0].VulnerabilityID != nil {
		t.Fatal("repeat audit escaped private project collection")
	}
	for _, example := range []struct{ class, severity string }{{"命令注入", "high"}, {"XSS", "medium"}, {"信息泄露", "low"}} {
		proof, err := app.PrepareEvidence(revision.ID, source, app.CodeFindingInput{Name: example.class, VulnClass: example.class, Severity: example.severity, Summary: "测试证据", Path: source.Path, StartLine: 2, EndLine: 2, Track: "DATAFLOW", Symbol: "query", EntryPoint: "GET /orders", Trace: "参数流", Recommendation: "校验输入", Verification: "source_only"})
		must(err)
		evidenceJSON, _ := json.Marshal(proof)
		extra := findingInput
		extra.Name, extra.VulnClass, extra.Severity, extra.Evidence = example.class, example.class, example.severity, string(evidenceJSON)
		_, err = (&artexdb.DB{DB: secondDB}).Exploration(next.ExplorationID).RecordFinding(ctx, extra)
		must(err)
	}
	must(tasks.FinishTask(ctx, next, "done", ""))
	verifyCodeAuditRuntime(t, sqlDB, tasks, facade, store, connector, owner, p, in)
	verifyCodeAuditConversation(t, sqlDB, tasks, facade, store, connector, owner, p, in)
	// Retired scanner records stay stored, but cannot affect AI overview counts
	// or block explicit project deletion, even with a former queue/lease status.
	for _, status := range []string{"queued", "running", "cancelling", "partial"} {
		scanID := uuid.NewString()
		must(db.Exec(`INSERT INTO code_audit_static_scan(id,project_id,revision_id,request_id,request_hash,languages,rule_digest,status,finding_count)
   VALUES(?,?,?,?,'retired-fixture','["java"]','retired-fixture',?,1)`, scanID, p.ID, revision.ID, uuid.NewString(), status).Error)
		must(db.Exec(`INSERT INTO code_audit_static_finding(id,scan_id,fingerprint,engine,language,rule_id,display_name,severity,vulnclass,summary,evidence)
   VALUES(?,?,'retired-static-fixture','codeql','java','retired-fixture','Historical result','critical','CWE-89','Historical result','{}')`, uuid.NewString(), scanID).Error)
	}
	verifyCodeAuditOverview(t, db, facade, owner, other, org, p, foreign)
	verifyCodeAuditPlannerInterruption(t, sqlDB, tasks, facade, store, connector, owner, p, in)
	verifyCodeAuditConversationDeletion(t, db, tasks, facade, store, owner, other, p, in)
	verifyCodeAuditRunDeletion(t, db, tasks, facade, store, connector, owner, other, p, foreign, in)
	verifyCodeAuditLifecycle(t, db, tasks, facade, store, owner, other, p, in)
	verifyDeletedProjectOverview(t, facade, owner, p.ID)
	must(db.Exec(`UPDATE tenant_membership SET role='viewer' WHERE user_id=?`, owner).Error)
	if _, err = facade.Upload(ctx, owner, p.ID, "again.zip", buf.Bytes()); err == nil {
		t.Fatal("viewer uploaded source")
	}
	if _, err = store.SourceFile(ctx, secondExec, "src/main.go"); err == nil {
		t.Fatal("revoked execution reads source")
	}
}
