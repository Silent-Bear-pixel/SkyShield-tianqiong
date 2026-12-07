package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"gorm.io/gorm"
)

// Main-chat analysis has no worker IntentID. Bind its actual audit purpose
// under the same task lease; concurrent calls reuse the purpose's node.
func (s *Store) EnsureAuditIntent(ctx context.Context, task airuntime.TaskExecution, phase string) (int64, error) {
	var id int64
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		id, err = ensureAuditIntent(tx, ctx, task, phase)
		return err
	})
	return id, err
}

func ensureAuditIntent(tx *gorm.DB, ctx context.Context, task airuntime.TaskExecution, phase string) (int64, error) {
	purpose := app.AuditPhasePurpose(phase)
	if purpose == "" {
		return 0, fmt.Errorf("未知审计阶段 %q", phase)
	}
	if err := tx.Exec(`SELECT id FROM public.ai_task WHERE id=? FOR UPDATE`, task.ID).Error; err != nil {
		return 0, err
	}
	if _, err := (&Store{DB: tx}).ExecutionSource(ctx, task); err != nil {
		return 0, err
	}
	var scope struct {
		ExplorationID int64
		Goal          string
	}
	if err := tx.Raw(`SELECT exploration_id,goal FROM public.ai_task WHERE id=?`, task.ID).Scan(&scope).Error; err != nil {
		return 0, err
	}
	if scope.ExplorationID != task.ExplorationID {
		return 0, fmt.Errorf("审计探索范围不匹配")
	}
	if err := tx.Exec(`SELECT set_config('tianqiong.task_id',?,TRUE),set_config('tianqiong.owner_user_id',?,TRUE),set_config('tianqiong.execution_id',?,TRUE),set_config('tianqiong.execution_mode',tianqiong_ai.task_run_mode(?::bigint,?::uuid),TRUE)`, strconv.FormatInt(task.ID, 10), strconv.Itoa(task.UserID), task.RunID, task.ID, task.RunID).Error; err != nil {
		return 0, err
	}
	var goal int64
	if err := tx.Raw(`SELECT id FROM tianqiong_ai.exploration_nodes WHERE exploration_id=? AND kind='goal' ORDER BY id LIMIT 1`, scope.ExplorationID).Scan(&goal).Error; err != nil {
		return 0, err
	}
	if goal == 0 && scope.Goal != "" {
		raw, _ := json.Marshal(map[string]any{"text": scope.Goal, "source": "task_definition"})
		if err := tx.Raw(`INSERT INTO tianqiong_ai.exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES(?,'goal',?::jsonb,0,'open','system') RETURNING id`, scope.ExplorationID, string(raw)).Scan(&goal).Error; err != nil {
			return 0, err
		}
		if err := tx.Exec(`INSERT INTO tianqiong_ai.exploration_edges(exploration_id,src_id,rel,dst_id) SELECT exploration_id,id,'spawns',? FROM tianqiong_ai.exploration_nodes WHERE exploration_id=? AND kind='fact' AND state='origin' ON CONFLICT DO NOTHING`, goal, scope.ExplorationID).Error; err != nil {
			return 0, err
		}
	}
	var id int64
	if err := tx.Raw(`SELECT id FROM tianqiong_ai.exploration_nodes WHERE exploration_id=? AND kind='intent' AND state<>'deleted' AND payload->>'auditPhase'=? AND payload->>'source'='code_audit_workflow' ORDER BY id LIMIT 1`, scope.ExplorationID, phase).Scan(&id).Error; err != nil {
		return 0, err
	}
	if id == 0 {
		raw, _ := json.Marshal(map[string]any{"summary": phase + " · " + purpose, "auditPhase": phase, "source": "code_audit_workflow"})
		if err := tx.Raw(`INSERT INTO tianqiong_ai.exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES(?,'intent',?::jsonb,5,'open','system') RETURNING id`, scope.ExplorationID, string(raw)).Scan(&id).Error; err != nil {
			return 0, err
		}
	}
	err := tx.Exec(`INSERT INTO tianqiong_ai.exploration_edges(exploration_id,src_id,rel,dst_id) SELECT exploration_id,id,'derived_from',? FROM tianqiong_ai.exploration_nodes WHERE exploration_id=? AND kind='fact' AND state='origin' ON CONFLICT DO NOTHING`, id, scope.ExplorationID).Error
	return id, err
}
