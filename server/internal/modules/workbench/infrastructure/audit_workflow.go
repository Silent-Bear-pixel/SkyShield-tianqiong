package infrastructure

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/tool"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

type auditWorkflowStore interface {
	AuditCheckpoints(context.Context, airuntime.TaskExecution) ([]app.AuditCheckpoint, error)
	WriteAuditCheckpoint(context.Context, airuntime.TaskExecution, *app.AuditCheckpoint, bool) error
}

type auditWorkflow struct {
	mu            sync.Mutex
	store         auditWorkflowStore
	mode          string
	last          string
	stalled       int
	progress      uint64
	lastProgress  uint64
	seen          map[[32]byte]bool
	phase         string
	phaseCalls    int
	checkpointDue bool
}

func (p *StaticPolicy) BeginChat(_ context.Context) error {
	store, ok := p.store.(auditWorkflowStore)
	if !ok {
		return fmt.Errorf("代码审计进度存储不可用")
	}
	p.workflow = &auditWorkflow{store: store, seen: make(map[[32]byte]bool)}
	return nil
}

func (p *StaticPolicy) ChatContinuation(ctx context.Context) (string, error) {
	w := p.workflow
	if w == nil {
		return "", nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.mode == "answer" {
		return "", nil
	}
	items, err := w.store.AuditCheckpoints(ctx, p.task)
	if err != nil {
		return "", err
	}
	pending := app.PendingAuditPhases(items)
	if w.mode == "audit" && len(pending) == 0 {
		return "", nil
	}
	// Timestamps alone are not progress (repeating the same checkpoint must not
	// evade the no-progress guard).
	snapshot := append([]app.AuditCheckpoint(nil), items...)
	for i := range snapshot {
		snapshot[i].UpdatedAt = time.Time{}
	}
	sort.Slice(snapshot, func(i, j int) bool { return snapshot[i].Phase < snapshot[j].Phase })
	state, _ := json.Marshal(snapshot)
	if string(state) == w.last && w.progress == w.lastProgress {
		w.stalled++
	} else {
		w.last = string(state)
		w.lastProgress = w.progress
		w.stalled = 0
	}
	if w.stalled >= 3 {
		return "", fmt.Errorf("审计尚未完成：模型连续多次既未获取新证据也未保存阶段结论，已保留已有记录；待完成：%s", strings.Join(pending, ", "))
	}
	if w.mode == "" {
		return "先调用 audit_workflow 识别本次请求：审计/继续审计用 action=start；仅解释或查看进度用 action=answer。审计请求必须自主推进，不能询问是否继续。", nil
	}
	w.refreshPhase(pending)
	if w.phaseCalls > 0 {
		w.checkpointDue = true
	}
	return "审计尚未完成，请执行工具调用，不能只描述下一步或询问是否继续。当前阶段：" + w.phase + "。" + phaseInstruction(w.phase) + "\n已有证据足以给出本阶段结论时保存 audit_workflow checkpoint；还缺少具体源码时继续读取和检查，必要时用 action=continue 记录剩余工作。不得把未检查内容标记为已完成。", nil
}

func (p *StaticPolicy) workflowTool() tool.CoreTool {
	props := map[string]any{
		"action":  map[string]any{"type": "string", "enum": []string{"start", "status", "checkpoint", "continue", "answer"}},
		"restart": map[string]any{"type": "boolean", "description": "仅用户要求重审且原审计已完成时使用"},
		"phase":   map[string]any{"type": "string", "enum": app.AuditPhases},
		"status":  map[string]any{"type": "string", "enum": []string{"reviewed", "not_applicable", "blocked"}},
		"summary": stringProperty("阶段证据、覆盖模块和未覆盖范围。REPORT 必须是含 0–6 章节的完整 Markdown 报告，不能只填已完成；漏洞 PoC 必须使用 HTTP raw 的 http 代码块，不能附 curl 命令。非 HTTP 或证据不足时明确说明。"),
	}
	return sourceTool("audit_workflow", "代码审计持久化阶段控制。审计请求先 start 恢复，普通问答用 answer；checkpoint 保存结论；continue 记录剩余工作（不影响源码工具使用）；status 查看进度。不得把尚未检查写为不适用或已完成。", props, []string{"action"}, false, func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		var in struct {
			Action                 string
			Restart                bool
			Phase, Status, Summary string
		}
		if json.Unmarshal(raw, &in) != nil {
			return tool.Errorf("无效的工作流参数"), nil
		}
		w := p.workflow
		w.mu.Lock()
		defer w.mu.Unlock()
		switch in.Action {
		case "answer":
			if w.mode == "audit" {
				return tool.Errorf("本轮已开始审计，不能通过 answer 跳过剩余阶段；真实阻碍用 blocked 保存"), nil
			}
			w.mode = "answer"
		case "start":
			if err := w.store.WriteAuditCheckpoint(ctx, p.task, nil, in.Restart); err != nil {
				return tool.Errorf(err.Error()), nil
			}
			w.mode = "audit"
			if in.Restart {
				w.phase = ""
			}
		case "checkpoint":
			if w.mode != "audit" {
				return tool.Errorf("审计请求先调用 action=start"), nil
			}
			next := app.AuditCheckpoint{Phase: in.Phase, Status: in.Status, Summary: in.Summary}
			if err := w.store.WriteAuditCheckpoint(ctx, p.task, &next, false); err != nil {
				return tool.Errorf(err.Error()), nil
			}
			w.checkpointDue = false
			w.phaseCalls = 0
		case "continue":
			if w.mode != "audit" || len(strings.TrimSpace(in.Summary)) < 12 {
				return tool.Errorf("先 start；continue 的 summary 需明确尚缺的源码/链路和下一步，至少 12 字节"), nil
			}
			w.checkpointDue = false
			w.phaseCalls = 0
		case "status":
		default:
			return tool.Errorf("action 必须是 start/status/checkpoint/continue/answer"), nil
		}
		items, err := w.store.AuditCheckpoints(ctx, p.task)
		if err != nil {
			return tool.Errorf("审计进度不可用"), nil
		}
		blocked := []string{}
		for _, item := range items {
			if item.Status == "blocked" {
				blocked = append(blocked, item.Phase)
			}
		}
		status := "running"
		if len(items) == 0 {
			status = "not_started"
		} else if len(app.PendingAuditPhases(items)) == 0 {
			status = "completed"
			if len(blocked) > 0 {
				status = "completed_with_gaps"
			}
		}
		pending := app.PendingAuditPhases(items)
		w.refreshPhase(pending)
		var intentID int64
		if w.mode == "audit" && w.phase != "" && in.Action != "status" {
			intentID, err = p.store.EnsureAuditIntent(ctx, p.task, w.phase)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
		}
		return jsonResult(map[string]any{"mode": w.mode, "status": status, "phases": items, "pending": pending, "blocked": blocked, "complete": len(pending) == 0, "currentPhase": w.phase, "intentId": intentID, "nextAction": phaseInstruction(w.phase)})
	})
}
