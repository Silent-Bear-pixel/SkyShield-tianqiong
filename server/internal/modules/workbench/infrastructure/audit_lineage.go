package infrastructure

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/tool"
)

func (p *StaticPolicy) auditIntent(ctx context.Context, explicit int64, phase string) (int64, error) {
	if explicit < 0 {
		return 0, fmt.Errorf("intent_id 必须为本任务意图 ID")
	}
	if explicit > 0 {
		return explicit, nil
	}
	if id := agent.RunInfoFrom(ctx).IntentID; id > 0 {
		return id, nil
	}
	if phase == "" && p.workflow != nil {
		p.workflow.mu.Lock()
		if p.workflow.mode == "audit" {
			phase = p.workflow.phase
		}
		p.workflow.mu.Unlock()
	}
	if phase == "" {
		return 0, fmt.Errorf("缺少分析意图；先 audit_workflow start 或 add_intent，并传 intent_id")
	}
	return p.store.EnsureAuditIntent(ctx, p.task, phase)
}

type auditFactTool struct {
	tool.CoreTool
	policy *StaticPolicy
}

func (t auditFactTool) Call(ctx context.Context, raw json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	var input map[string]json.RawMessage
	if json.Unmarshal(raw, &input) != nil || input == nil {
		return tool.Errorf("事实参数无效"), nil
	}
	parse := func(raw json.RawMessage) (int64, error) {
		if len(raw) == 0 || string(raw) == "null" {
			return 0, nil
		}
		var n int64
		if json.Unmarshal(raw, &n) == nil && n > 0 {
			return n, nil
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			n, err := strconv.ParseInt(s, 10, 64)
			if err == nil && n > 0 {
				return n, nil
			}
		}
		return 0, fmt.Errorf("intent_id 必须为正整数意图 ID")
	}
	defaultID, err := parse(input["intent_id"])
	if err != nil {
		return tool.Errorf(err.Error()), nil
	}
	var batch []map[string]json.RawMessage
	if data, ok := input["facts"]; ok && json.Unmarshal(data, &batch) != nil {
		return tool.Errorf("facts 数组无效"), nil
	}
	items := batch
	if len(items) == 0 {
		items = []map[string]json.RawMessage{input}
	}
	for _, item := range items {
		if item == nil {
			return tool.Errorf("事实参数无效"), nil
		}
		id, err := parse(item["intent_id"])
		if err != nil {
			return tool.Errorf(err.Error()), nil
		}
		if id == 0 {
			id = defaultID
		}
		id, err = t.policy.auditIntent(ctx, id, "")
		if err != nil {
			return tool.Errorf(err.Error()), nil
		}
		item["intent_id"], _ = json.Marshal(id)
	}
	if len(batch) > 0 {
		input["facts"], _ = json.Marshal(batch)
	}
	encoded, _ := json.Marshal(input)
	return t.CoreTool.Call(ctx, encoded, tc)
}
