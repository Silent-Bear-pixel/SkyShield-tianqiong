package db

import (
	"database/sql"
	"fmt"
)

// linkFactsTx records explicit evidence lineage in the same transaction as the
// result. The task root and another exploration's facts cannot serve as proof.
func linkFactsTx(tx *sql.Tx, explorationID, resultID int64, facts []int64) error {
	if len(facts) > 128 {
		return fmt.Errorf("fact_ids 过多，请引用直接支持本结论的事实")
	}
	seen := map[int64]bool{}
	for _, id := range facts {
		if id <= 0 {
			return fmt.Errorf("fact_ids 必须是有效的事实节点 ID")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		var found int64
		err := tx.QueryRow(`SELECT id FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='fact' AND state='confirmed' FOR SHARE`, id, explorationID).Scan(&found)
		if err == sql.ErrNoRows {
			return fmt.Errorf("fact_id %d 必须是本任务实际记录的事实，不能使用起点、意图或其他任务节点", id)
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, explorationID, found, RelDerivedFrom, resultID); err != nil {
			return err
		}
	}
	return nil
}
