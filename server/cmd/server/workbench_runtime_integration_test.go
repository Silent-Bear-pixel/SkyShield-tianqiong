package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/workbench/infrastructure"
)

// Deterministic model exercises the actual planner/worker harness and tool
// schemas without API credentials or claiming to evaluate audit quality.
type codeAuditProvider struct {
	mainChat           bool
	db                 *sql.DB
	exploration, asset int64
	mu                 sync.Mutex
	counts             map[string]int
	constraint         string
}

func (p *codeAuditProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	role := "goals"
	for _, item := range req.Tools {
		if item.Name == "record_fact" {
			role = "worker"
		}
	}
	for _, item := range req.Tools {
		if item.Name == "add_intent" {
			role = "planner"
		}
	}
	if p.mainChat {
		role = "worker"
	}
	p.mu.Lock()
	index := p.counts[role]
	p.counts[role]++
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		prompt := strings.Join(req.System, "\n")
		if !strings.Contains(prompt, agent.CredentialEvidenceInstructions) {
			yield(llm.StreamEvent{}, fmt.Errorf("%s missing current credential presentation policy", role))
			return
		}
		if p.constraint != "" && (role == "planner" || role == "worker") {
			if !strings.Contains(prompt, p.constraint) || strings.LastIndex(prompt, agent.CredentialEvidenceInstructions) <= strings.LastIndex(prompt, p.constraint) {
				yield(llm.StreamEvent{}, fmt.Errorf("%s lost saved constraints or did not append the current display policy", role))
				return
			}
		}
		for _, item := range req.Tools {
			switch item.Name {
			case "Bash", "Read", "Write", "WebFetch", "mcp__fixture", "execute_extra_tool":
				yield(llm.StreamEvent{}, fmt.Errorf("static %s exposed %s", role, item.Name))
				return
			}
		}
		name := ""
		var input any
		switch {
		case role == "goals" && index == 0:
			name = "set_goals"
			input = map[string]any{"text": "完成源码 fixture 审计并登记证据"}
		case role == "planner" && index == 0:
			name = "add_intent"
			input = map[string]any{"summary": "读取源码并审计 SQL 参数", "asset_ids": []int64{p.asset}, "priority": 5}
		case p.mainChat && index == 0:
			if strings.Contains(strings.Join(req.System, "\n"), "你不亲自探索") || !strings.Contains(strings.Join(req.System, "\n"), "audit_workflow") {
				yield(llm.StreamEvent{}, fmt.Errorf("audit inherited human interface prompt"))
				return
			}
			if len(req.Tools) != 2 || req.Tools[0].Name != "audit_workflow" || req.Tools[1].Name != "ReadToolOutput" {
				yield(llm.StreamEvent{}, fmt.Errorf("audit tools available before workflow admission"))
				return
			}
			name = "audit_workflow"
			input = map[string]any{"action": "start"}
		case role == "worker" && (index == 0 || p.mainChat && index == 1):
			name = "source_read"
			input = map[string]any{"path": "pom.xml", "startLine": 180, "endLine": 420}
		case role == "worker" && (index == 1 || p.mainChat && index == 2):
			name = "source_read"
			input = map[string]any{"path": "pom.xml", "startLine": 380, "endLine": 420}
		case role == "worker" && (index == 2 || p.mainChat && index == 3):
			name = "source_read"
			input = map[string]any{"path": "src/main.go", "startLine": 1, "endLine": 1000}
		case role == "worker" && (index == 3 || p.mainChat && index == 4):
			name = "report_finding"
			class := "fixture-e2e"
			if p.mainChat {
				class = "fixture-chat"
			}
			input = app.CodeFindingInput{FindingReportFields: app.FindingReportFields{PoC: "待补充：合成源码不包含可还原的 HTTP 路由"}, Name: "Harness 查询证据", VulnClass: class, Severity: "中", Summary: "确定性工具链验证", Path: "src/main.go", StartLine: 2, EndLine: 2, Track: "DATAFLOW", Symbol: "query", EntryPoint: "fixture", Trace: "源码 request 到 query", Recommendation: "使用参数化", Verification: "source_only"}
		case p.mainChat && index == 5:
			name = "add_intent"
			input = map[string]any{"summary": "对话中整理的后续审计意图", "asset_ids": []int64{p.asset}, "priority": 5}
		case p.mainChat && index >= 7 && index <= 21 && index%2 == 1:
			phase := app.AuditPhases[(index-7)/2]
			name = "audit_workflow"
			summary := "实际检查 src/main.go:1-2；fixture 范围，仅验证流程，不能评价真实项目安全。"
			status := "reviewed"
			if phase == "MEMORY" {
				status = "not_applicable"
			}
			if phase == "REPORT" {
				summary = ""
				for i := 0; i <= 6; i++ {
					summary += fmt.Sprintf("## %d. 审计报告章节\nfixture 证据与覆盖限制，未运行时验证。\n", i)
				}
			}
			input = map[string]any{"action": "checkpoint", "phase": phase, "status": status, "summary": summary}
		case role == "planner" && index > 0:
			var complete bool
			err := p.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tianqiong_ai.findings WHERE task_id=(SELECT id FROM ai_task WHERE exploration_id=$1) AND vulnclass='fixture-e2e') AND EXISTS(SELECT 1 FROM tianqiong_ai.exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='done')`, p.exploration).Scan(&complete)
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			// A real planner ends after goal_met succeeds. Do not make this
			// fixture depend on a forced turn cap to stop repeating the tool.
			for _, message := range req.Messages {
				for _, used := range message.ToolUses() {
					if used.Name == "goal_met" {
						complete = false
					}
				}
			}
			if complete {
				name = "goal_met"
				input = map[string]any{"reason": "源码已阅读，证据已登记；此测试只证明运行链路"}
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		stop := "end_turn"
		if name != "" {
			raw, _ := json.Marshal(input)
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("%s-%d", role, index), ToolName: name}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(raw)}, nil) {
				return
			}
			stop = "tool_use"
		} else {
			text := "本轮处理完成"
			if p.mainChat && index < 22 {
				text = "是否继续审计下一个模块？"
			}
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: text}, nil) {
				return
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}
func (p *codeAuditProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	a := llm.NewAccumulator()
	for e, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		a.Add(e)
	}
	return a.Message(), a.StopReason, a.Usage, nil
}

func verifyCodeAuditRuntime(t *testing.T, db *sql.DB, tasks *airepo.TaskStore, facade *app.Facade, source infra.SourceStore, connector *airuntime.TaskGraphConnector, owner int, p *app.Project, in app.CreateRun) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	in.RequestID = uuid.NewString()
	run, err := facade.CreateRun(ctx, owner, p.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	const savedConstraint = "仅审计已上传源码；凭证展示需脱敏（历史规则）。"
	if _, err = tasks.SaveTaskConstraint(ctx, owner, run.TaskID, 0, "deny", savedConstraint); err != nil {
		t.Fatal(err)
	}
	if _, err = tasks.ControlTask(ctx, owner, run.TaskID, "start", false); err != nil {
		t.Fatal(err)
	}
	task, err := tasks.ClaimTask(ctx, uuid.NewString())
	if err != nil || task == nil || task.ID != run.TaskID {
		t.Fatal("claim runtime task", err)
	}
	task, err = tasks.StampTaskStart(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	provider := &codeAuditProvider{db: db, exploration: task.ExplorationID, asset: p.AssetID, counts: map[string]int{}, constraint: savedConstraint}
	runner := airuntime.NewTaskRunner(connector, t.TempDir(), func(int) []tool.CoreTool { t.Error("generic host tools assembled"); return nil }, nil)
	runner.SetWorkbenchResolver(infra.Resolver(source))
	runner.SetNativeTools(true, func(context.Context, int, string, []tool.CoreTool) ([]tool.CoreTool, error) {
		t.Error("generic tool layer invoked")
		return nil, nil
	})
	result, err := runner.RunTask(ctx, airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: task.TenantID, UserID: owner, RunID: task.ActiveRun, WorkbenchKind: task.WorkbenchKind, WorkerCount: 1, MaxTurns: 0, Goal: task.Goal, Description: task.Description, Bootstrap: true}, provider, "fixture")
	if err != nil || result.Status != "done" {
		t.Fatalf("static runner result %+v error %v", result, err)
	}
	if err = tasks.FinishTask(ctx, task, "done", ""); err != nil {
		t.Fatal(err)
	}
	constraints, err := tasks.ListTaskConstraints(ctx, owner, task.ID)
	if err != nil || len(constraints) != 1 || constraints[0].Text != savedConstraint {
		t.Fatal("credential display policy modified the saved task constraints", err)
	}
	findings, total, err := facade.Store.ListFindings(ctx, owner, p.ID, run.ID, 1, 20)
	if err != nil || total != 1 || len(findings) != 1 || findings[0].VulnerabilityID != nil {
		t.Fatalf("runtime projection %+v total=%d error=%v", findings, total, err)
	}
	assertPrivateCodeAuditRun(t, db, run.TaskID)
	assertPagedReadReceipts(t, db, run.TaskID)
	assertCodeAuditLineage(t, db, task.ID)
	if _, _, err = tasks.CreateFindingRetest(ctx, owner, findings[0].ID, ""); err != aiapp.ErrStaticAuditRetest {
		t.Fatalf("static audit entered network retester: %v", err)
	}
}

func verifyCodeAuditConversation(t *testing.T, db *sql.DB, tasks *airepo.TaskStore, facade *app.Facade, source infra.SourceStore, connector *airuntime.TaskGraphConnector, owner int, p *app.Project, in app.CreateRun) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	in.RequestID = uuid.NewString()
	in.Conversation = true
	run, err := facade.CreateRun(ctx, owner, p.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	chatRun := uuid.NewString()
	task, err := tasks.ClaimMainChat(ctx, owner, run.TaskID, chatRun)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "created" || task.Queued {
		t.Fatal("conversation started automatic task")
	}
	execution := airuntime.TaskExecution{ID: task.ID, ExplorationID: task.ExplorationID, TenantID: task.TenantID, UserID: owner, RunID: chatRun, WorkbenchKind: task.WorkbenchKind, ExecutionMode: "main_chat", Goal: task.Goal, Description: task.Description}
	runner := airuntime.NewTaskRunner(connector, t.TempDir(), func(int) []tool.CoreTool { t.Error("chat exposed generic host tools"); return nil }, nil)
	runner.SetWorkbenchResolver(infra.Resolver(source))
	runner.SetNativeTools(true, func(context.Context, int, string, []tool.CoreTool) ([]tool.CoreTool, error) {
		t.Error("chat invoked generic tool layer")
		return nil, nil
	})
	provider := &codeAuditProvider{db: db, exploration: task.ExplorationID, asset: p.AssetID, counts: map[string]int{}, mainChat: true}
	runner.SetAgentResolver(func(_ context.Context, _ int, key string) (airuntime.ChatAgentDefinition, error) {
		if key != airuntime.CodeAuditAgentKey {
			t.Errorf("audit resolved shared role %s", key)
		}
		definition, _ := airuntime.BuiltinChatAgent(key)
		definition.RuntimeConfigured = true
		definition.MaxTurns = 100
		definition.RunSeconds = 30
		return definition, nil
	})
	runner.SetRoleProviderResolver(func(_ context.Context, _ int, key string) (llm.Provider, string, bool, error) {
		if key != airuntime.CodeAuditAgentKey {
			t.Errorf("audit model resolved shared role %s", key)
		}
		return provider, "fixture", true, nil
	})
	reply, err := runner.ChatIndependent(ctx, execution, provider, "fixture", "请阅读源码并登记证据，再整理后续审计意图")
	if err != nil || reply == "" {
		t.Fatalf("independent code conversation: %q %v", reply, err)
	}
	trace, err := tasks.ListMainTranscript(ctx, owner, task.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	reportVisible := false
	for _, item := range trace {
		if item.Kind == "assistant_message" && item.Summary == reply {
			reportVisible = true
		}
	}
	if !reportVisible {
		t.Fatal("saved audit report was hidden by intermediate model results")
	}
	// Exercise the shared transcript projection with the ordinary duplicate
	// wrapper and a distinct terminal error from the same admitted execution.
	scoped, err := connector.OpenForExecution(ctx, execution)
	if err != nil {
		t.Fatal(err)
	}
	defer scoped.Close()
	var duplicateID, errorID int64
	if _, err = scoped.ExecContext(ctx, `INSERT INTO tianqiong_ai.activity(exploration_id,worker,kind,summary,detail,execution_id) VALUES($1,'mainagent','result','short preview','duplicate answer fixture',$2::uuid)`, task.ExplorationID, chatRun); err != nil {
		t.Fatal(err)
	}
	if err = scoped.QueryRowContext(ctx, `INSERT INTO tianqiong_ai.activity(exploration_id,worker,kind,summary,execution_id) VALUES($1,'mainagent','assistant_message','duplicate answer fixture',$2::uuid) RETURNING id`, task.ExplorationID, chatRun).Scan(&duplicateID); err != nil {
		t.Fatal(err)
	}
	if err = scoped.QueryRowContext(ctx, `INSERT INTO tianqiong_ai.activity(exploration_id,worker,kind,summary,is_error,execution_id) VALUES($1,'mainagent','assistant_message','distinct terminal failure fixture',TRUE,$2::uuid) RETURNING id`, task.ExplorationID, chatRun).Scan(&errorID); err != nil {
		t.Fatal(err)
	}
	trace, err = tasks.ListMainTranscript(ctx, owner, task.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	errorVisible := false
	for _, item := range trace {
		if item.ID == duplicateID {
			t.Fatal("identical final wrapper was displayed twice")
		}
		if item.ID == errorID {
			errorVisible = true
		}
	}
	if !errorVisible {
		t.Fatal("terminal failure was hidden by an earlier result")
	}
	var checkpoints, continuations int
	if err = db.QueryRow(`SELECT count(*) FROM code_audit_checkpoint WHERE task_id=$1 AND status<>'pending'`, task.ID).Scan(&checkpoints); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow(`SELECT count(*) FROM tianqiong_ai.activity WHERE exploration_id=$1 AND kind='progress' AND summary='审计阶段尚未全部完成，正在自动继续。'`, task.ExplorationID).Scan(&continuations); err != nil {
		t.Fatal(err)
	}
	if checkpoints != 8 || continuations < 8 {
		t.Fatalf("audit stopped early: phases=%d continuations=%d", checkpoints, continuations)
	}
	progressStore := source.(interface {
		AuditCheckpoints(context.Context, airuntime.TaskExecution) ([]app.AuditCheckpoint, error)
		WriteAuditCheckpoint(context.Context, airuntime.TaskExecution, *app.AuditCheckpoint, bool) error
	})
	forged := execution
	forged.UserID++
	intent, err := source.EnsureAuditIntent(ctx, execution, "DATAFLOW")
	if err != nil || intent <= 0 {
		t.Fatal("audit intent was not saved", err)
	}
	again, err := source.EnsureAuditIntent(ctx, execution, "DATAFLOW")
	if err != nil || again != intent {
		t.Fatal("audit intent was duplicated", err)
	}
	if _, err = source.EnsureAuditIntent(ctx, forged, "DATAFLOW"); err == nil {
		t.Fatal("foreign owner created an audit intent")
	}
	wrongExploration := execution
	wrongExploration.ExplorationID++
	if _, err = source.EnsureAuditIntent(ctx, wrongExploration, "DATAFLOW"); err == nil {
		t.Fatal("audit intent escaped exploration scope")
	}
	if _, err = progressStore.AuditCheckpoints(ctx, forged); err == nil {
		t.Fatal("foreign owner read audit checkpoints")
	}
	if err = progressStore.WriteAuditCheckpoint(ctx, forged, nil, true); err == nil {
		t.Fatal("foreign owner reset audit checkpoints")
	}
	report, err := facade.Report(ctx, owner, p.ID, run.ID)
	if err != nil || !strings.Contains(report.Markdown, "6.4 审计阶段与覆盖说明") {
		t.Fatal("report lost saved coverage", err)
	}
	if err = tasks.ReleaseMainChat(ctx, owner, task.ID, chatRun); err != nil {
		t.Fatal(err)
	}
	if err = progressStore.WriteAuditCheckpoint(ctx, execution, nil, true); err == nil {
		t.Fatal("expired reply changed checkpoints")
	}
	if _, err = source.EnsureAuditIntent(ctx, execution, "DATAFLOW"); err == nil {
		t.Fatal("expired chat changed audit lineage")
	}
	if err = tasks.ProcessMainChatWakes(ctx); err != nil {
		t.Fatal(err)
	}
	task, err = tasks.GetTask(ctx, owner, task.ID)
	if err != nil || task.Status != "created" || task.Queued {
		t.Fatalf("conversation silently queued automatic audit: %+v %v", task, err)
	}
	findings, total, err := facade.Store.ListFindings(ctx, owner, p.ID, run.ID, 1, 20)
	if err != nil || total != 1 || len(findings) != 1 || findings[0].VulnerabilityID != nil {
		t.Fatalf("chat finding not projected: %+v %d %v", findings, total, err)
	}
	assertPrivateCodeAuditRun(t, db, run.TaskID)
	assertPagedReadReceipts(t, db, run.TaskID)
	assertCodeAuditLineage(t, db, task.ID)
	tools, err := tasks.ListWorkbenchToolExecutions(ctx, owner, "source_read", 0, 51, false, "code_audit")
	if err != nil {
		t.Fatal(err)
	}
	var callID int64
	for _, item := range tools {
		if item.TaskID == task.ID && item.Status == "succeeded" {
			callID = item.ID
		}
	}
	if callID == 0 {
		t.Fatalf("chat tool/result not visible: %+v", tools)
	}
	hidden, err := tasks.ListWorkbenchToolExecutions(ctx, owner, "", callID, 1, true, "asm")
	if err != nil || len(hidden) != 0 {
		t.Fatalf("ASM tool detail leaked code record: %+v %v", hidden, err)
	}
	if _, err = source.SourceFile(ctx, execution, "src/main.go"); err == nil {
		t.Fatal("ended chat can still read source")
	}
	code, err := tasks.ListTaskPage(ctx, owner, 0, aiapp.TaskListFilter{WorkbenchKind: "code_audit"})
	if err != nil || len(code) < 1 {
		t.Fatal("code tasks missing", err)
	}
	for _, item := range code {
		if item.WorkbenchKind != "code_audit" {
			t.Fatal("task scope mixed")
		}
	}
	ordinary, err := tasks.ListTaskPage(ctx, owner, 0, aiapp.TaskListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range ordinary {
		if item.WorkbenchKind != "asm" {
			t.Fatal("default list includes code audit")
		}
	}
}

func assertPrivateCodeAuditRun(t *testing.T, db *sql.DB, task int64) {
	t.Helper()
	var links, inventory, occurrences int
	err := db.QueryRow(`SELECT (SELECT count(*) FROM ai_finding_risk_link WHERE task_id=$1),
	 (SELECT count(*) FROM vulnerability WHERE raw_output->>'aiTaskId'=$1::text),
	 (SELECT count(*) FROM workbench_finding_occurrence o JOIN workbench_run r ON r.id=o.run_id WHERE r.task_id=$1)`, task).Scan(&links, &inventory, &occurrences)
	if err != nil || links != 0 || inventory != 0 || occurrences != 1 {
		t.Fatalf("private code finding links=%d inventory=%d occurrences=%d error=%v", links, inventory, occurrences, err)
	}
}

func assertPagedReadReceipts(t *testing.T, db *sql.DB, task int64) {
	t.Helper()
	var correct, incorrect int
	err := db.QueryRow(`SELECT count(*) FILTER(WHERE (start_line=180 AND end_line=379) OR (start_line=380 AND end_line=420)),count(*) FILTER(WHERE end_line>420 OR start_line<180) FROM code_audit_source_read WHERE task_id=$1 AND path='pom.xml'`, task).Scan(&correct, &incorrect)
	if err != nil || correct != 2 || incorrect != 0 {
		t.Fatalf("runtime read ranges: correct=%d incorrect=%d %v", correct, incorrect, err)
	}
}
