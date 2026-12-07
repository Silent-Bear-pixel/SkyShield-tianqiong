package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
	"gorm.io/gorm"
)

// Interactive audits do not run the planner's goal decomposer. Register the
// user's existing task goal on start, without inferring that it has been met.
func (s *Store) EnsureAuditGoal(ctx context.Context, t airuntime.TaskExecution) (int64, error) {
	var goal int64
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		b, err := binding(tx, t, true)
		if err != nil {
			return err
		}
		var exploration int64
		if err = tx.Raw(`SELECT exploration_id FROM ai_task WHERE id=?`, b.Run.TaskID).Scan(&exploration).Error; err != nil {
			return err
		}
		if exploration != t.ExplorationID {
			return fmt.Errorf("任务探索范围不匹配")
		}
		if err = tx.Raw(`SELECT id FROM tianqiong_ai.exploration_nodes WHERE exploration_id=? AND kind='goal' ORDER BY id LIMIT 1`, t.ExplorationID).Scan(&goal).Error; err != nil || goal > 0 {
			return err
		}
		if strings.TrimSpace(b.Run.Goal) == "" {
			return fmt.Errorf("任务缺少分析目标")
		}
		// Keep the graph's execution fence active on this transaction, as on
		// the runtime graph connection. Never use a setup/human bypass here.
		if err = tx.Exec(`SELECT set_config('tianqiong.task_id',?,TRUE),set_config('tianqiong.owner_user_id',?,TRUE),set_config('tianqiong.execution_id',?,TRUE),set_config('tianqiong.execution_mode',tianqiong_ai.task_run_mode(?::bigint,?::uuid),TRUE)`, strconv.FormatInt(t.ID, 10), strconv.Itoa(t.UserID), t.RunID, t.ID, t.RunID).Error; err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{"text": b.Run.Goal, "source": "task_definition"})
		if err = tx.Raw(`INSERT INTO tianqiong_ai.exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES(?,'goal',?::jsonb,0,'open','system') RETURNING id`, t.ExplorationID, string(payload)).Scan(&goal).Error; err != nil {
			return err
		}
		return tx.Exec(`INSERT INTO tianqiong_ai.exploration_edges(exploration_id,src_id,rel,dst_id) SELECT exploration_id,id,'spawns',? FROM tianqiong_ai.exploration_nodes WHERE exploration_id=? AND kind='fact' AND state='origin' ON CONFLICT DO NOTHING`, goal, t.ExplorationID).Error
	})
	return goal, err
}
