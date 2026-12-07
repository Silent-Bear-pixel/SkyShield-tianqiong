package infrastructure

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/norma/tool"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

// Remind the model to save a durable conclusion periodically. This is not a
// source-read quota: legitimate evidence reads remain available throughout an
// active audit, including while a checkpoint is due.
const auditPhaseBatch = 24

func phaseInstruction(phase string) string {
	switch phase {
	case "PROFILE":
		return "完成文件分页枚举、模块/语言/入口/依赖画像及排除范围后立即保存 PROFILE checkpoint；本阶段不要提前展开全部漏洞类别。优先复用历史已读取的证据，不要重复枚举已完成的页。"
	case "DATAFLOW":
		return "检查适用模块的输入、危险调用和防护，追踪 source→path→sink；有证据的发现立即 report_finding，记录检索与覆盖缺口，然后保存 DATAFLOW checkpoint。"
	case "AUTHZ":
		return "检查认证、路由白名单、对象/租户/角色权限强制点；追踪主体到资源及服务实现，有证据的发现立即 report_finding，保存 AUTHZ checkpoint。"
	case "STATE":
		return "检查业务状态、不变量、敏感操作、事务、幂等及并发边界；明确缺失的业务上下文，保存 STATE checkpoint。"
	case "CONFIG":
		return "检查部署配置、管理接口、凭据处理、调试设置和依赖；区分源码事实与部署条件，不凭版本猜测 CVE。有证据的发现立即 report_finding，保存 CONFIG checkpoint。"
	case "MEMORY":
		return "识别本地代码、JNI/FFI/unsafe 和内存边界；若项目不含适用代码，写出源码依据后标记 not_applicable；否则审查并保存 MEMORY checkpoint。"
	case "REVIEW":
		return "调用 list_findings 复核已登记的发现、误报、防护和覆盖缺口；将历史分析中有证据但尚未登记的发现用 report_finding 保存，不能只在文字中提到。完成后保存 REVIEW checkpoint。"
	case "REPORT":
		return "读取 CodeAudit report-template.md 和 finding-snippet.md，用 list_findings 的实际已登记结果统计风险，结合阶段结论写完整 0–6 章节报告，保存 REPORT checkpoint。不得用未登记的猜测充当漏洞。" + app.AuditPoCInstructions
	default:
		return "审计阶段已保存，直接返回报告和覆盖限制。"
	}
}

// Called with the workflow lock held.
func (w *auditWorkflow) refreshPhase(pending []string) {
	phase := ""
	if len(pending) > 0 {
		phase = pending[0]
	}
	if phase != w.phase {
		w.phase, w.phaseCalls, w.checkpointDue = phase, 0, false
	}
}

func (p *StaticPolicy) ChatTurn(ctx context.Context) (airuntime.WorkbenchChatTurn, error) {
	w := p.workflow
	if w == nil {
		return airuntime.WorkbenchChatTurn{}, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.mode == "answer" {
		return airuntime.WorkbenchChatTurn{}, nil
	}
	if w.mode == "" {
		return airuntime.WorkbenchChatTurn{Instruction: "先调用 audit_workflow：审计请求用 start，普通问答用 answer。请实际调用工具，不要只描述计划或输出工具协议说明。", Tools: []string{"audit_workflow"}}, nil
	}
	items, err := w.store.AuditCheckpoints(ctx, p.task)
	if err != nil {
		return airuntime.WorkbenchChatTurn{}, err
	}
	pending := app.PendingAuditPhases(items)
	w.refreshPhase(pending)
	if len(pending) == 0 {
		return airuntime.WorkbenchChatTurn{}, nil
	}
	if w.phaseCalls >= auditPhaseBatch {
		w.checkpointDue = true
	}
	turn := airuntime.WorkbenchChatTurn{Instruction: "【系统保存的审计进度】当前阶段：" + w.phase + "；待完成：" + strings.Join(pending, ", ") + "。\n" + phaseInstruction(w.phase) + "\n使用实际工具调用推进，不要以思考、总结或询问用户代替执行。缺少材料如实记录；未检查不能写 reviewed/not_applicable。"}
	if w.checkpointDue {
		turn.Instruction += "\n本阶段已进行一批检查，请及时保存阶段结论。证据足够则登记发现并保存 checkpoint；尚需查证时继续调用 source_read/source_search，必要时用 audit_workflow(action=continue,summary=具体剩余工作) 记录下一步。源码工具始终可用，不能为了保存 checkpoint 跳过尚待核实的链路。缺少材料确实无法完成可标记 blocked。不要只输出计划而不执行。"
	}
	return turn, nil
}

func (p *StaticPolicy) ChatResult(ctx context.Context) (string, error) {
	w := p.workflow
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.mode != "audit" {
		return "", nil
	}
	items, err := w.store.AuditCheckpoints(ctx, p.task)
	if err != nil {
		return "", err
	}
	if len(app.PendingAuditPhases(items)) > 0 {
		return "", nil
	}
	for _, item := range items {
		if item.Phase == "REPORT" {
			return app.PresentAuditReportPoCs(item.Summary), nil
		}
	}
	return "", nil
}

type auditProgressTool struct {
	tool.CoreTool
	workflow *auditWorkflow
}

func (t auditProgressTool) Call(ctx context.Context, raw json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	w := t.workflow
	w.mu.Lock()
	if w.mode == "" && t.Name() != "audit_workflow" {
		w.mu.Unlock()
		return tool.Errorf("先调用 audit_workflow(action=start) 恢复审计阶段；普通问答用 action=answer，再使用源码工具"), nil
	}
	w.mu.Unlock()
	result, err := t.CoreTool.Call(ctx, raw, tc)
	if err != nil || result.IsError {
		return result, err
	}
	switch t.Name() {
	case "source_tree", "source_search", "source_read", "audit_skill", "record_fact", "report_finding":
		// Equivalent/repeated requests and status polling cannot manufacture
		// progress. Successful new evidence resets the guard even before a
		// checkpoint; failures and prose never do. Source revisions are immutable.
		var input any
		if json.Unmarshal(raw, &input) != nil {
			return result, nil
		}
		canonical, _ := json.Marshal(input)
		key := sha256.Sum256(append([]byte(t.Name()+":"), canonical...))
		w.mu.Lock()
		if !w.seen[key] {
			w.seen[key] = true
			w.progress++
			w.phaseCalls++
		}
		w.mu.Unlock()
	}
	return result, nil
}
