package main

import (
	"context"
	"errors"
	"reflect"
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

func verifyCodeAuditConversationDeletion(t *testing.T, db *gorm.DB, tasks *airepo.TaskStore, facade *app.Facade, store workbenchwiring.WorkbenchStore, owner, other int, project *app.Project, input app.CreateRun) {
	t.Helper()
	verifyLegacyWorkbenchChatEntries(t, db)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	input.RequestID = uuid.NewString()
	background, err := facade.CreateRun(ctx, owner, project.ID, input)
	must(err)
	if _, err = facade.Conversation(ctx, owner, background.TaskID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("background task exposed as conversation", err)
	}
	if err = facade.DeleteConversation(ctx, owner, background.TaskID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("conversation deletion accepted a background task", err)
	}
	input.Conversation = true
	if _, err = facade.CreateRun(ctx, owner, project.ID, input); !errors.Is(err, app.ErrConflict) {
		t.Fatal("retry changed task creation into conversation creation", err)
	}
	backgroundLease := uuid.NewString()
	_, err = tasks.ClaimMainChat(ctx, owner, background.TaskID, backgroundLease)
	must(err)
	items, err := facade.Conversations(ctx, owner, 0)
	must(err)
	for _, item := range items {
		if item.ID == background.TaskID {
			t.Fatal("task detail chat promoted a background task to the chat list")
		}
	}
	must(tasks.ReleaseMainChat(ctx, owner, background.TaskID, backgroundLease))
	_, err = tasks.ControlTask(ctx, owner, background.TaskID, "start", false)
	must(err)
	queued, err := tasks.GetTask(ctx, owner, background.TaskID)
	must(err)
	if !queued.Queued {
		t.Fatal("hidden task could not be queued for background execution")
	}
	_, err = tasks.ControlTask(ctx, owner, background.TaskID, "stop", false)
	must(err)
	input.RequestID = uuid.NewString()
	run, err := facade.CreateRun(ctx, owner, project.ID, input)
	must(err)
	if _, err = facade.Conversation(ctx, owner, run.TaskID); err != nil {
		t.Fatal("explicit chat draft missing before first message", err)
	}
	lease := uuid.NewString()
	task, err := tasks.ClaimMainChat(ctx, owner, run.TaskID, lease)
	must(err)
	scope := airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: assets.DefaultTenantID, UserID: owner, RunID: lease, WorkbenchKind: app.CodeAudit, ExecutionMode: "main_chat"}
	if _, err = store.SourceFile(ctx, scope, "src/main.go"); err != nil {
		t.Fatal(err)
	}
	if _, err = facade.Conversation(ctx, other, run.TaskID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("foreign conversation exposed", err)
	}
	if err = facade.DeleteConversation(ctx, other, run.TaskID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("foreign deletion allowed", err)
	}
	must(db.Exec(`UPDATE tenant_membership SET role='viewer' WHERE user_id=?`, owner).Error)
	if err = facade.DeleteConversation(ctx, owner, run.TaskID); err == nil {
		t.Fatal("viewer deletion allowed")
	}
	must(db.Exec(`UPDATE tenant_membership SET role='analyst' WHERE user_id=?`, owner).Error)
	before, err := facade.Overview(ctx, owner, project.ID, 1, 20)
	must(err)
	must(facade.DeleteConversation(ctx, owner, run.TaskID))
	must(facade.DeleteConversation(ctx, owner, run.TaskID)) // Idempotent retry.
	if _, err = facade.Conversation(ctx, owner, run.TaskID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("deleted conversation still exposed", err)
	}
	if _, err = store.SourceFile(ctx, scope, "src/main.go"); err == nil {
		t.Fatal("deleted reply can still access source")
	}
	if _, err = tasks.ClaimMainChat(ctx, owner, run.TaskID, uuid.NewString()); err == nil {
		t.Fatal("deleted conversation admitted new turn")
	}
	if _, err = tasks.GetTask(ctx, owner, run.TaskID); err != nil {
		t.Fatal("conversation deletion removed audit task", err)
	}
	if _, err = facade.Report(ctx, owner, project.ID, run.ID); err != nil {
		t.Fatal("conversation deletion removed report", err)
	}
	after, err := facade.Overview(ctx, owner, project.ID, 1, 20)
	must(err)
	if before.FindingCount != after.FindingCount || before.RunCount != after.RunCount || before.ProjectCount != after.ProjectCount {
		t.Fatal("conversation deletion changed project statistics", before, after)
	}
	must(tasks.ReleaseMainChat(ctx, owner, run.TaskID, lease))
	// Delete a conversation with a registered finding as well: evidence must
	// remain in project reports and the aggregate, independent of rail removal.
	var findingTask int64
	must(db.Raw(`SELECT r.task_id FROM workbench_run r JOIN workbench_finding_occurrence o ON o.run_id=r.id WHERE r.project_id=? AND r.chat_enabled ORDER BY r.task_id DESC LIMIT 1`, project.ID).Scan(&findingTask).Error)
	must(facade.DeleteConversation(ctx, owner, findingTask))
	after, err = facade.Overview(ctx, owner, project.ID, 1, 20)
	must(err)
	if after.FindingCount != before.FindingCount {
		t.Fatal("conversation deletion discarded finding evidence")
	}
	// At least two pages, with a deleted entry in front of live entries.
	var last int64
	for range 52 {
		input.RequestID = uuid.NewString()
		row, err := facade.CreateRun(ctx, owner, project.ID, input)
		must(err)
		last = row.TaskID
	}
	must(facade.DeleteConversation(ctx, owner, last))
	input.Conversation = false
	for range 3 {
		input.RequestID = uuid.NewString()
		_, err := facade.CreateRun(ctx, owner, project.ID, input)
		must(err)
	}
	items, err = facade.Conversations(ctx, owner, 0)
	must(err)
	if len(items) != 51 {
		t.Fatalf("unexpected first page length %d", len(items))
	}
	for _, item := range items {
		if item.ID == last || item.ID == run.TaskID || item.ID == findingTask {
			t.Fatal("deleted conversation consumed a page")
		}
	}
	next, err := facade.Conversations(ctx, owner, items[49].ID)
	must(err)
	if len(next) < 1 || next[0].ID != items[50].ID {
		t.Fatal("conversation cursor skipped entries")
	}
}

// The preceding runtime fixtures contain real background audits and a real
// independent conversation. Rehearse the upgrade from a schema without the
// entry flag inside a rolled-back transaction, preserving those distinctions.
func verifyLegacyWorkbenchChatEntries(t *testing.T, db *gorm.DB) {
	t.Helper()
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	defer tx.Rollback()
	type entry struct {
		TaskID      int64
		ChatEnabled bool
	}
	var before, after []entry
	query := `SELECT task_id,chat_enabled FROM workbench_run ORDER BY task_id`
	if err := tx.Raw(query).Scan(&before).Error; err != nil {
		t.Fatal(err)
	}
	chatCount := 0
	for _, item := range before {
		if item.ChatEnabled {
			chatCount++
		}
	}
	if chatCount == 0 || chatCount == len(before) {
		t.Fatal("upgrade fixture must contain both chats and background tasks")
	}
	for _, direction := range []string{"down", "up"} {
		body, err := migrationsFS.ReadFile("migrations/000097_workbench_chat_entry." + direction + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		// Let the test own the transaction; production migrations own their own.
		sql := strings.TrimSuffix(strings.TrimSpace(strings.Replace(string(body), "BEGIN;", "", 1)), "COMMIT;")
		if err = tx.Exec(sql).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Raw(query).Scan(&after).Error; err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("legacy upgrade changed task/chat visibility: before=%+v after=%+v", before, after)
	}
}
