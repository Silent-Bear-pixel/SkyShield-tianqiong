package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/workbench/infrastructure"
)

// Fail the planner only after a worker is executing, so the real harness must
// drain that worker and persist the correct cancellation reason.
type interruptedAuditProvider struct {
	*codeAuditProvider
	plannerError    error
	plannerCalls    int
	workerCalls     int
	workerStarted   chan struct{}
	workerCause     chan string
	workerStartOnce sync.Once
}

func (p *interruptedAuditProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	planner, worker := false, false
	for _, item := range req.Tools {
		planner = planner || item.Name == "add_intent"
		worker = worker || item.Name == "record_fact"
	}
	if planner {
		p.plannerCalls++
		if p.plannerCalls > 1 {
			return func(yield func(llm.StreamEvent, error) bool) {
				select {
				case <-p.workerStarted:
					yield(llm.StreamEvent{}, p.plannerError)
				case <-ctx.Done():
					yield(llm.StreamEvent{}, ctx.Err())
				}
			}
		}
	} else if worker {
		p.workerCalls++
		if p.workerCalls == 1 {
			return p.codeAuditProvider.Stream(ctx, req)
		}
		return func(yield func(llm.StreamEvent, error) bool) {
			p.workerStartOnce.Do(func() { close(p.workerStarted) })
			<-ctx.Done()
			code, _, _, _ := agent.AbortReason(ctx)
			p.workerCause <- code
			yield(llm.StreamEvent{}, ctx.Err())
		}
	}
	return p.codeAuditProvider.Stream(ctx, req)
}

type resumedAuditProvider struct {
	*codeAuditProvider
	checkedTranscript, priorReadPresent bool
}

func (p *resumedAuditProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	planner, worker := false, false
	for _, item := range req.Tools {
		planner = planner || item.Name == "add_intent"
		worker = worker || item.Name == "record_fact"
	}
	if worker && !planner && !p.checkedTranscript {
		p.checkedTranscript = true
		raw, _ := json.Marshal(req.Messages)
		p.priorReadPresent = strings.Contains(string(raw), "worker-0") && strings.Contains(string(raw), "source_read")
	}
	return p.codeAuditProvider.Stream(ctx, req)
}

func (p *resumedAuditProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for event, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(event)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (p *interruptedAuditProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for event, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(event)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func verifyCodeAuditPlannerInterruption(t *testing.T, db *sql.DB, tasks *airepo.TaskStore, facade *app.Facade, source infra.SourceStore, connector *airuntime.TaskGraphConnector, owner int, project *app.Project, input app.CreateRun) {
	t.Helper()
	// This scenario explicitly opts into a deadline to test remaining-budget resume.
	input.TimeoutSeconds = 600
	for _, scenario := range []struct {
		name, status, cause string
		err                 error
	}{
		{"idle model pauses", "paused", "task_paused", agent.ErrModelIdle},
		{"failed planner pauses", "paused", "task_paused", errors.New("fixture model failure")},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			input.RequestID = uuid.NewString()
			run, err := facade.CreateRun(ctx, owner, project.ID, input)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tasks.ControlTask(ctx, owner, run.TaskID, "start", false); err != nil {
				t.Fatal(err)
			}
			task, err := tasks.ClaimTask(ctx, uuid.NewString())
			if err != nil || task == nil || task.ID != run.TaskID {
				t.Fatalf("claim test task: %+v %v", task, err)
			}
			task, err = tasks.StampTaskStart(ctx, task)
			if err != nil {
				t.Fatal(err)
			}
			provider := &interruptedAuditProvider{
				codeAuditProvider: &codeAuditProvider{db: db, exploration: task.ExplorationID, asset: project.AssetID, counts: map[string]int{}},
				plannerError:      scenario.err, workerStarted: make(chan struct{}), workerCause: make(chan string, 1),
			}
			runner := airuntime.NewTaskRunner(connector, t.TempDir(), nil)
			runner.SetWorkbenchResolver(infra.Resolver(source))
			out, err := runner.RunTask(ctx, airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: task.TenantID, UserID: owner, RunID: task.ActiveRun, WorkbenchKind: task.WorkbenchKind, WorkerCount: 1, MaxTurns: 10, Goal: task.Goal, Description: task.Description, Deadline: time.Now().Add(10 * time.Second), Bootstrap: true}, provider, "fixture")
			if !errors.Is(err, scenario.err) || out.Status != scenario.status || ctx.Err() != nil {
				t.Fatalf("planner outcome: %+v %v, parent=%v", out, err, ctx.Err())
			}
			select {
			case cause := <-provider.workerCause:
				if cause != scenario.cause {
					t.Fatalf("worker cancellation = %q, want %q", cause, scenario.cause)
				}
			default:
				t.Fatal("planner exited before a running worker was drained")
			}
			var savedReason string
			if err = db.QueryRowContext(ctx, `SELECT detail FROM tianqiong_ai.activity WHERE exploration_id=$1 AND worker='work#1' AND kind='result' ORDER BY id DESC LIMIT 1`, task.ExplorationID).Scan(&savedReason); err != nil || !strings.Contains(savedReason, scenario.cause) || strings.Contains(savedReason, "后端进程正在关闭") {
				t.Fatalf("worker activity lost the actual interruption: %q %v", savedReason, err)
			}
			if err = tasks.FinishTask(ctx, task, out.Status, out.Reason); err != nil {
				t.Fatal(err)
			}
			var frozenAt sql.NullTime
			if err = db.QueryRowContext(ctx, `SELECT budget_paused_at FROM ai_task WHERE id=$1`, task.ID).Scan(&frozenAt); err != nil || !frozenAt.Valid || time.Since(frozenAt.Time) > 5*time.Second {
				t.Fatalf("failure did not freeze the running budget: %+v %v", frozenAt, err)
			}
			// Simulate a long pause with five minutes remaining. Metadata edits
			// during the pause must not be used as the suspension timestamp.
			if _, err = db.ExecContext(ctx, `UPDATE ai_task SET first_run_at=clock_timestamp()-interval '2 hours',deadline_at=clock_timestamp()-interval '55 minutes',budget_paused_at=clock_timestamp()-interval '1 hour',updated_at=clock_timestamp() WHERE id=$1`, task.ID); err != nil {
				t.Fatal(err)
			}
			if scenario.name == "failed planner pauses" {
				// A pre-upgrade failed task must also expose the same recovery path.
				if _, err = db.ExecContext(ctx, `UPDATE ai_task SET status='failed',completed_at=clock_timestamp() WHERE id=$1`, task.ID); err != nil {
					t.Fatal(err)
				}
			}
			var originalStart time.Time
			var intentsBefore, goalsBefore, readsBefore int
			if err = db.QueryRowContext(ctx, `SELECT first_run_at,(SELECT count(*) FROM tianqiong_ai.exploration_nodes WHERE exploration_id=t.exploration_id AND kind='intent'),(SELECT count(*) FROM tianqiong_ai.exploration_nodes WHERE exploration_id=t.exploration_id AND kind='goal'),(SELECT count(*) FROM tianqiong_ai.activity WHERE exploration_id=t.exploration_id AND kind='tool_result' AND tool='source_read') FROM ai_task t WHERE id=$1`, task.ID).Scan(&originalStart, &intentsBefore, &goalsBefore, &readsBefore); err != nil || readsBefore != 1 {
				t.Fatalf("saved checkpoint before resume: %d reads, %v", readsBefore, err)
			}
			queued, err := tasks.ControlTask(ctx, owner, task.ID, "resume", false)
			if err != nil || queued.ID != task.ID || queued.ExplorationID != task.ExplorationID || !queued.Queued {
				t.Fatalf("resume changed task identity: %+v %v", queued, err)
			}
			if _, err = tasks.ControlTask(ctx, owner, task.ID, "resume", false); err == nil {
				t.Fatal("duplicate resume queued a second execution")
			}
			resumed, err := tasks.ClaimTask(ctx, uuid.NewString())
			if err != nil || resumed == nil || resumed.ID != task.ID || resumed.ActiveRun == task.ActiveRun {
				t.Fatalf("resume did not obtain a new execution fence: %+v %v", resumed, err)
			}
			resumed, err = tasks.StampTaskStart(ctx, resumed)
			if err != nil || resumed.DeadlineAt == nil || resumed.FirstRunAt == nil || !resumed.FirstRunAt.Equal(originalStart) || time.Until(*resumed.DeadlineAt) < 295*time.Second || time.Until(*resumed.DeadlineAt) > 301*time.Second {
				t.Fatalf("resume did not restore only the remaining budget: %+v %v", resumed, err)
			}
			repeated, err := tasks.StampTaskStart(ctx, resumed)
			if err != nil || !repeated.DeadlineAt.Equal(*resumed.DeadlineAt) {
				t.Fatalf("repeated start replenished budget: %+v %v", repeated, err)
			}
			if alive, e := tasks.HeartbeatTask(ctx, task); e != nil || alive {
				t.Fatalf("stale execution renewed after resume: %v %v", alive, e)
			}
			if err = tasks.FinishTask(ctx, task, "failed", "stale completion"); err != nil {
				t.Fatal(err)
			}
			continued := &resumedAuditProvider{codeAuditProvider: &codeAuditProvider{db: db, exploration: task.ExplorationID, asset: project.AssetID, counts: map[string]int{"planner": 1, "worker": 1}}}
			execution := taskExecution(resumed)
			execution.WorkbenchKind = resumed.WorkbenchKind
			execution.Bootstrap = !resumed.BootstrapComplete
			finished, err := runner.RunTask(ctx, execution, continued, "fixture")
			if err != nil || finished.Status != "done" || !continued.checkedTranscript || !continued.priorReadPresent || continued.counts["goals"] != 0 {
				t.Fatalf("resume did not continue the saved transcript: %+v %v, transcript=%v, priorRead=%v, goals=%d", finished, err, continued.checkedTranscript, continued.priorReadPresent, continued.counts["goals"])
			}
			var intentsAfter, goalsAfter, originalReadCalls int
			if err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM tianqiong_ai.exploration_nodes WHERE exploration_id=$1 AND kind='intent'),(SELECT count(*) FROM tianqiong_ai.exploration_nodes WHERE exploration_id=$1 AND kind='goal'),(SELECT count(*) FROM tianqiong_ai.activity WHERE exploration_id=$1 AND kind='tool_use' AND tool='source_read' AND tool_use_id='worker-0')`, task.ExplorationID).Scan(&intentsAfter, &goalsAfter, &originalReadCalls); err != nil || intentsBefore != intentsAfter || goalsBefore != goalsAfter || originalReadCalls != 1 {
				t.Fatalf("resume duplicated completed work: intents=%d/%d goals=%d/%d reads=%d error=%v", intentsBefore, intentsAfter, goalsBefore, goalsAfter, originalReadCalls, err)
			}
			if err = tasks.FinishTask(ctx, resumed, finished.Status, finished.Reason); err != nil {
				t.Fatal(err)
			}
			if _, err = facade.DeleteRun(ctx, owner, project.ID, run.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}
