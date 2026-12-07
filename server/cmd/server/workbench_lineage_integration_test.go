package main

import (
	"database/sql"
	"testing"
)

func assertCodeAuditLineage(t *testing.T, db *sql.DB, task int64) {
	t.Helper()
	var total, connected int
	if err := db.QueryRow(`SELECT count(*) FROM tianqiong_ai.findings WHERE task_id=$1`, task).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(DISTINCT f.id) FROM tianqiong_ai.findings f
 JOIN tianqiong_ai.exploration_edges support ON support.dst_id=f.node_id AND support.rel='derived_from'
 JOIN tianqiong_ai.exploration_nodes fact ON fact.id=support.src_id AND fact.kind='fact' AND fact.state='confirmed'
 JOIN tianqiong_ai.exploration_edges produced ON produced.dst_id=fact.id AND produced.rel='yields'
 JOIN tianqiong_ai.exploration_nodes intent ON intent.id=produced.src_id AND intent.kind='intent'
 JOIN tianqiong_ai.exploration_edges rooted ON rooted.dst_id=intent.id AND rooted.rel='derived_from'
 JOIN tianqiong_ai.exploration_nodes root ON root.id=rooted.src_id AND root.kind='fact' AND root.state='origin'
 WHERE f.task_id=$1`, task).Scan(&connected); err != nil {
		t.Fatal(err)
	}
	if total == 0 || connected != total {
		t.Fatalf("audit findings lack origin→intent→fact→finding chain: %d/%d", connected, total)
	}
}
