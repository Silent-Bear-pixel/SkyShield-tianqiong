package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// Optional operator diagnostic: a READ ONLY transaction can examine a saved
// task without restarting its audit or writing nodes/checkpoints. The export
// omits snippets, evidence, PoCs and raw source from the browser fixture.
func TestCodeAuditLineageReadOnlyDiagnostic(t *testing.T) {
	dsn := os.Getenv("SKYSHIELD_LINEAGE_READONLY_DSN")
	if dsn == "" {
		t.Skip("read-only diagnostic not requested")
	}
	id, err := strconv.ParseInt(os.Getenv("SKYSHIELD_LINEAGE_TASK"), 10, 64)
	if err != nil || id <= 0 {
		t.Fatal("task id required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var owner int
	if err = tx.QueryRowContext(ctx, `SELECT owner_user_id FROM public.ai_task WHERE id=$1 AND workbench_kind='code_audit' AND deleted_at IS NULL`, id).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	scoped, err := gorm.Open(postgres.New(postgres.Config{Conn: tx}), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := airepo.NewTaskStore(scoped).ReadTaskGraph(ctx, owner, id)
	if err != nil {
		t.Fatal(err)
	}
	nodes := []map[string]any{}
	edges := []map[string]any{}
	for _, n := range graph.Nodes {
		var raw map[string]any
		_ = json.Unmarshal(n.Payload, &raw)
		payload := map[string]any{}
		for _, key := range []string{"summary", "text", "auditPhase", "projectionSource", "confidence"} {
			if value, ok := raw[key]; ok {
				payload[key] = value
			}
		}
		nodes = append(nodes, map[string]any{"id": strconv.FormatInt(n.ID, 10), "kind": n.Kind, "state": n.State, "priority": n.Priority, "payload": payload, "readOnly": n.ReadOnly, "createdAt": n.CreatedAt})
	}
	for _, e := range graph.Edges {
		edges = append(edges, map[string]any{"source": strconv.FormatInt(e.SourceID, 10), "target": strconv.FormatInt(e.TargetID, 10), "relation": e.Relation})
	}
	if len(edges) == 0 {
		t.Fatal("saved audit still has no evidence lineage")
	}
	if out := os.Getenv("SKYSHIELD_LINEAGE_EXPORT"); out != "" {
		data, _ := json.Marshal(map[string]any{"nodes": nodes, "edges": edges, "assets": []any{}, "truncated": graph.Truncated, "projected": graph.Projected})
		if err = os.MkdirAll(filepath.Dir(out), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(out, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("task %d read-only graph: %d nodes, %d edges, projected=%v", id, len(nodes), len(edges), graph.Projected)
}
