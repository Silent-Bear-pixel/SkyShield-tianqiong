package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	artexdb "github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"gorm.io/gorm"
)

func verifyFirmwareOverview(t *testing.T, db *gorm.DB, f *app.Facade, dsn string, owner, other, org int) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	before, err := f.Overview(ctx, owner, "", 1, 20)
	must(err)
	p, err := f.CreateProject(ctx, owner, app.CreateProject{DisplayName: "统计固件", OrganizationID: org})
	must(err)
	empty, err := f.CreateProject(ctx, owner, app.CreateProject{DisplayName: "空项目", OrganizationID: org})
	must(err)
	foreign, err := f.CreateProject(ctx, other, app.CreateProject{DisplayName: "其他账号", OrganizationID: org})
	must(err)
	first, err := f.Upload(ctx, owner, p.ID, "first.bin", bytes.NewReader([]byte("first")))
	must(err)
	second, err := f.Upload(ctx, owner, p.ID, "second.bin", bytes.NewReader([]byte("second")))
	must(err)
	tasks := airepo.NewTaskStore(db)
	connector, err := airuntime.NewTaskGraphConnector(dsn)
	must(err)
	var taskIDs []int64
	for _, item := range []struct{ image, severity, category, name string }{
		{first.ID, "high", "NET-03", "shared"}, {first.ID, "low", "NET-03", "shared"},
		{second.ID, "critical", "NET-03", "shared"}, {first.ID, "medium", "WEB-01", "web"},
	} {
		run, err := f.CreateRun(ctx, owner, p.ID, app.CreateRun{ImageID: item.image, RequestID: uuid.NewString(), Goal: "overview fixture", Conversation: true})
		must(err)
		lease := uuid.NewString()
		task, err := tasks.ClaimMainChat(ctx, owner, run.TaskID, lease)
		must(err)
		execution := airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: task.TenantID, UserID: owner, RunID: lease, WorkbenchKind: app.Kind, ExecutionMode: "main_chat"}
		raw := json.RawMessage(`{"fixture":"overview"}`)
		imageSHA := first.SHA256
		if item.image == second.ID {
			imageSHA = second.SHA256
		}
		ev, err := f.Store.SaveEvidence(ctx, execution, app.Evidence{Tool: "fixture", Status: "complete", TargetSHA256: imageSHA, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Payload: raw})
		must(err)
		data := app.Finding{Name: item.name, Category: item.category, Location: "fixture:42", Severity: item.severity, EvidenceIDs: []string{ev.ID}}
		evidence, err := json.Marshal(map[string]any{"kind": app.Kind, "runId": run.ID, "finding": data})
		must(err)
		connection, err := connector.OpenForExecution(ctx, execution)
		must(err)
		graph := (&artexdb.DB{DB: connection}).Exploration(task.ExplorationID)
		_, err = graph.RecordFinding(ctx, artexdb.RecordFindingInput{TaskID: task.ID, Name: item.name, VulnClass: item.category, Severity: item.severity, Summary: "overview fixture", Evidence: string(evidence), Worker: "test"})
		must(err)
		must(connection.Close())
		must(tasks.ReleaseMainChat(ctx, owner, task.ID, lease))
		taskIDs = append(taskIDs, task.ID)
	}
	single, err := f.Overview(ctx, owner, p.ID, 1, 20)
	must(err)
	if single.ProjectCount != 1 || single.ImageCount != 2 || single.RunCount != 4 || single.FindingCount != 3 || single.Critical != 1 || single.High != 0 || single.Medium != 1 || single.Low != 1 || single.TypeCount != 2 || len(single.Types) != 2 {
		t.Fatalf("incorrect image-scoped dedup/severity totals: %+v", single)
	}
	project, err := f.Store.GetProject(ctx, owner, p.ID, false)
	must(err)
	if project.FindingCount != single.FindingCount {
		t.Fatal("project/detail risk totals disagree", project, single)
	}
	if single.Projects[0].FindingCount != 3 || single.Projects[0].ImageCount != 2 || single.Projects[0].LastAuditAt == nil {
		t.Fatal("project metrics lost", single.Projects)
	}
	for _, typ := range single.Types {
		if typ.Category == "NET-03" {
			t.Fatal("baseline ID not mapped to its risk category")
		}
	}
	all, err := f.Overview(ctx, owner, "", 1, 1)
	must(err)
	next, err := f.Overview(ctx, owner, "", 2, 1)
	must(err)
	if all.ProjectCount != before.ProjectCount+2 || all.FindingCount != before.FindingCount+3 || len(all.Projects) != 1 || all.Projects[0].ID != p.ID || next.ProjectCount != all.ProjectCount || next.FindingCount != all.FindingCount || len(next.Projects) != 1 {
		t.Fatal("pagination changed global totals", all, next)
	}
	zero, err := f.Overview(ctx, owner, empty.ID, 1, 20)
	must(err)
	if zero.ProjectCount != 1 || zero.FindingCount != 0 || len(zero.Projects) != 1 || len(zero.Types) != 0 {
		t.Fatal("empty project omitted", zero)
	}
	for _, scope := range []struct {
		user    int
		project string
	}{{other, p.ID}, {owner, foreign.ID}} {
		if _, err = f.Overview(ctx, scope.user, scope.project, 1, 20); !errors.Is(err, app.ErrNotFound) {
			t.Fatal("foreign project statistics leaked", err)
		}
	}
	if _, err = f.Overview(ctx, owner, "bad-id", 1, 20); !errors.Is(err, app.ErrInvalid) {
		t.Fatal("invalid scope accepted")
	}
	verifyFirmwareVulnerabilities(t, db, f, owner, other, p.ID)
	must(db.Exec(`UPDATE ai_task SET deleted_at=clock_timestamp() WHERE id=?`, taskIDs[2]).Error)
	single, err = f.Overview(ctx, owner, p.ID, 1, 20)
	must(err)
	if single.FindingCount != 2 || single.Critical != 0 || single.RunCount != 3 {
		t.Fatal("deleted task still counted", single)
	}
	must(f.Store.DeleteProject(ctx, owner, p.ID))
	if _, err = f.Overview(ctx, owner, p.ID, 1, 20); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("deleted project still readable", err)
	}
}
