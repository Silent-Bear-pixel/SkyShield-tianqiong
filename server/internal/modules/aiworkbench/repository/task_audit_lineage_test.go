package repository

import (
	"encoding/json"
	"testing"

	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	codeapp "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

func auditGraphNode(id int64, kind, state string, payload any) aiapp.TaskGraphNode {
	raw, _ := json.Marshal(payload)
	return aiapp.TaskGraphNode{ID: id, Kind: kind, State: state, Payload: raw}
}

func TestAuditLineageRestoresOnlyExplicitEvidence(t *testing.T) {
	evidence := codeapp.CodeEvidence{Kind: codeapp.CodeAudit, RevisionID: "source-a", Path: "parser.go", StartLine: 2, EndLine: 3, Snippet: "query(input)", Track: "DATAFLOW"}
	raw, _ := json.Marshal(evidence)
	finding := auditGraphNode(13, "finding", "confirmed", map[string]any{"evidence": map[string]any{"poc": string(raw)}})
	finding.FindingID = 91
	other := finding
	other.ID = 15
	evidence.RevisionID = "foreign-source"
	raw, _ = json.Marshal(evidence)
	other.Payload, _ = json.Marshal(map[string]any{"evidence": map[string]any{"poc": string(raw)}})
	graph := &aiapp.TaskGraph{Nodes: []aiapp.TaskGraphNode{
		auditGraphNode(10, "fact", "origin", map[string]any{"summary": "audit"}),
		auditGraphNode(11, "fact", "confirmed", map[string]any{"summary": "DATAFLOW 主线：已阅读入口与查询"}),
		auditGraphNode(12, "fact", "confirmed", map[string]any{"summary": "未标注审计类别的历史观察"}), finding, other,
	}}
	before, _ := json.Marshal(graph.Nodes)
	projectCodeAuditLineage(graph, []codeapp.AuditCheckpoint{{Phase: "DATAFLOW", Status: "reviewed"}}, "source-a")
	if !graph.Projected || len(graph.Nodes) != 7 || len(graph.Edges) != 4 {
		t.Fatalf("lost recovery: %+v", graph)
	}
	for _, e := range graph.Edges {
		if e.TargetID == 12 || e.TargetID == 15 {
			t.Fatal("invented provenance for an unclassified fact or foreign revision")
		}
	}
	for _, n := range graph.Nodes[5:] {
		if !n.ReadOnly || n.ID >= 0 {
			t.Fatal("restored nodes are not read-only")
		}
	}
	after, _ := json.Marshal(graph.Nodes[:5])
	if string(before) != string(after) {
		t.Fatal("modified historical evidence")
	}
}

func TestAuditLineagePreservesStoredProofAndExplicitIntent(t *testing.T) {
	evidence, _ := json.Marshal(codeapp.CodeEvidence{Kind: codeapp.CodeAudit, RevisionID: "a", Path: "a.go", Snippet: "observed", StartLine: 1, EndLine: 1, Track: "DATAFLOW"})
	finding := auditGraphNode(4, "finding", "confirmed", map[string]any{"evidence": map[string]any{"poc": string(evidence)}})
	finding.FindingID = 8
	graph := &aiapp.TaskGraph{Nodes: []aiapp.TaskGraphNode{auditGraphNode(1, "fact", "origin", nil), auditGraphNode(2, "intent", "done", nil), auditGraphNode(3, "fact", "confirmed", nil), finding}, Edges: []aiapp.TaskGraphEdge{{SourceID: 1, Relation: "derived_from", TargetID: 2}, {SourceID: 2, Relation: "yields", TargetID: 3}, {SourceID: 3, Relation: "derived_from", TargetID: 4}}}
	projectCodeAuditLineage(graph, nil, "a")
	if graph.Projected || len(graph.Nodes) != 4 || len(graph.Edges) != 3 {
		t.Fatal("replaced an existing evidence chain")
	}
	// A legacy producer edge is an explicit source; do not assign another intent.
	graph.Edges = []aiapp.TaskGraphEdge{{SourceID: 1, Relation: "derived_from", TargetID: 2}, {SourceID: 2, Relation: "yields", TargetID: 4}}
	projectCodeAuditLineage(graph, nil, "a")
	if len(graph.Nodes) != 5 || graph.Edges[2].SourceID != 2 {
		t.Fatal("ignored explicit historical producer")
	}
}
