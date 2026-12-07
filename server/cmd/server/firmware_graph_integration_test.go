package main

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/agent"
	artexdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/tool"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/firmware/infrastructure"
	"gorm.io/gorm"
)

func verifyFirmwareLineage(t *testing.T, f *app.Facade, execution airuntime.TaskExecution, graph *artexdb.ExplorationStore, db *gorm.DB, finding app.Finding) func() {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	goal, err := f.Store.EnsureAuditGoal(ctx, execution)
	must(err)
	again, err := f.Store.EnsureAuditGoal(ctx, execution)
	must(err)
	if goal <= 0 || goal != again {
		t.Fatal("goal registration was not idempotent")
	}
	wrong := execution
	wrong.ExplorationID++
	if _, err := f.Store.EnsureAuditGoal(ctx, wrong); err == nil {
		t.Fatal("goal escaped task exploration")
	}
	policy, err := infra.Resolver(f)(ctx, execution)
	must(err)
	base := agent.NewToolSet(graph, "mainagent")
	base.SetTaskID(execution.ID)
	tools := map[string]tool.CoreTool{}
	for _, candidate := range policy.TransformTools(ctx, "mainagent", base.MainAgentTools()) {
		tools[candidate.Name()] = candidate
	}
	call := func(name string, input any, wantError bool) string {
		t.Helper()
		candidate := tools[name]
		if candidate == nil {
			t.Fatal("missing graph tool", name)
		}
		raw, _ := json.Marshal(input)
		result, err := candidate.Call(ctx, raw, nil)
		must(err)
		if result.IsError != wantError {
			t.Fatalf("%s error=%v: %s", name, result.IsError, result.Flatten())
		}
		return result.Flatten()
	}
	var intent, fact, hint, nextIntent int64
	_, err = fmt.Sscanf(call("add_intent", map[string]any{"summary": "Inspect fixture memory parser"}, false), "intent created: %d", &intent)
	must(err)
	_, err = fmt.Sscanf(call("record_fact", map[string]any{"summary": "Fixture parser lacks length bound", "intent_id": intent, "evidence": "fixture code:42", "confidence": "observed"}, false), "fact recorded: %d", &fact)
	must(err)
	body, _ := json.Marshal(finding)
	var input map[string]any
	must(json.Unmarshal(body, &input))
	input["intent_id"] = intent
	call("report_finding", input, true) // must not skip the supporting fact
	root, err := graph.OriginFactID()
	must(err)
	for _, invalid := range []int64{root, intent, 9223372036854775807} {
		input["fact_ids"] = []int64{invalid}
		call("report_finding", input, true)
	}
	var invalidFindings int64
	must(db.Raw(`SELECT count(*) FROM tianqiong_ai.exploration_nodes WHERE exploration_id=? AND kind='finding'`, execution.ExplorationID).Scan(&invalidFindings).Error)
	if invalidFindings != 0 {
		t.Fatal("rejected provenance left an orphan finding")
	}
	input["fact_ids"] = []int64{fact}
	call("report_finding", input, false)
	_, err = fmt.Sscanf(call("add_hint", map[string]any{"text": "Check adjacent parser paths", "fact_ids": []int64{fact}}, false), "hint added: %d", &hint)
	must(err)
	call("add_hint", map[string]any{"text": "Invalid source", "fact_ids": []int64{root}}, true)
	_, err = fmt.Sscanf(call("add_intent", map[string]any{"summary": "Validate the hint", "parent_ids": []int64{hint}}, false), "intent created: %d", &nextIntent)
	must(err)
	var support, feedback, yields int64
	must(db.Raw(`SELECT count(*) FROM tianqiong_ai.exploration_edges WHERE exploration_id=? AND src_id=? AND rel='derived_from'`, execution.ExplorationID, fact).Scan(&support).Error)
	must(db.Raw(`SELECT count(*) FROM tianqiong_ai.exploration_edges WHERE exploration_id=? AND src_id=? AND dst_id=? AND rel='derived_from'`, execution.ExplorationID, hint, nextIntent).Scan(&feedback).Error)
	must(db.Raw(`SELECT count(*) FROM tianqiong_ai.exploration_edges WHERE exploration_id=? AND src_id=? AND rel='yields'`, execution.ExplorationID, intent).Scan(&yields).Error)
	if support != 2 || feedback != 1 || yields != 2 {
		t.Fatal("incomplete intent→fact→finding/hint chain", support, feedback, yields)
	}
	call("prove_goal", map[string]any{"goal_id": goal, "evidence_id": fact, "reason": "report not saved yet"}, true)
	return func() {
		// A saved report doesn't automatically establish every security goal.
		var state string
		must(db.Raw(`SELECT state FROM tianqiong_ai.exploration_nodes WHERE id=?`, goal).Scan(&state).Error)
		if state != "open" {
			t.Fatal("report creation fabricated goal completion")
		}
		call("prove_goal", map[string]any{"goal_id": goal, "evidence_id": hint, "reason": "hint alone"}, true)
		call("prove_goal", map[string]any{"goal_id": goal, "evidence_id": root, "reason": "task definition alone"}, true)
		subgoal, err := graph.AddGoal(map[string]any{"text": "Record the fixture parser evidence"}, "test")
		must(err)
		call("prove_goal", map[string]any{"goal_id": subgoal, "evidence_id": fact, "reason": "The fixture fact records the required parser evidence"}, false)
		var proof int64
		must(db.Raw(`SELECT count(*) FROM tianqiong_ai.exploration_edges WHERE exploration_id=? AND src_id=? AND dst_id=? AND rel='proves'`, execution.ExplorationID, fact, subgoal).Scan(&proof).Error)
		if proof != 1 {
			t.Fatal("goal proof edge missing")
		}
	}
}
