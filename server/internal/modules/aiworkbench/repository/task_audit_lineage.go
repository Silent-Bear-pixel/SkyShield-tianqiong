package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	codeapp "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

// Called only after GetTask has enforced owner/tenant access. This projects
// existing structured evidence; it never writes graph, source or report data.
func (s *TaskStore) restoreCodeAuditLineage(ctx context.Context, task *aiapp.Task, graph *aiapp.TaskGraph) error {
	if task.WorkbenchKind != codeapp.CodeAudit || graph.Truncated {
		return nil
	}
	var revision string
	if err := s.db.WithContext(ctx).Raw(`SELECT revision_id::text FROM public.workbench_run WHERE task_id=?`, task.ID).Scan(&revision).Error; err != nil {
		return err
	}
	if revision == "" {
		return nil
	}
	var checkpoints []codeapp.AuditCheckpoint
	if err := s.db.WithContext(ctx).Raw(`SELECT phase,status,summary,updated_at FROM public.code_audit_checkpoint WHERE task_id=?`, task.ID).Scan(&checkpoints).Error; err != nil {
		return err
	}
	projectCodeAuditLineage(graph, checkpoints, revision)
	return nil
}

func projectCodeAuditLineage(graph *aiapp.TaskGraph, checkpoints []codeapp.AuditCheckpoint, revision string) {
	var root int64
	byID := map[int64]aiapp.TaskGraphNode{}
	phaseIntents := map[string]int64{}
	states := map[string]codeapp.AuditCheckpoint{}
	for _, cp := range checkpoints {
		states[cp.Phase] = cp
	}
	for _, node := range graph.Nodes {
		byID[node.ID] = node
		if node.Inherited {
			continue
		}
		if node.Kind == "fact" && node.State == "origin" {
			root = node.ID
		}
		var payload struct{ AuditPhase, Source string }
		if node.Kind == "intent" && node.State != "deleted" && json.Unmarshal(node.Payload, &payload) == nil && payload.Source == "code_audit_workflow" {
			phaseIntents[payload.AuditPhase] = node.ID
		}
	}
	if root == 0 {
		return
	}
	producer := map[int64]int64{}
	supported := map[int64]bool{}
	seen := map[string]bool{}
	for _, edge := range graph.Edges {
		seen[fmt.Sprintf("%d:%s:%d", edge.SourceID, edge.Relation, edge.TargetID)] = true
		if edge.Relation == "yields" && byID[edge.SourceID].Kind == "intent" {
			producer[edge.TargetID] = edge.SourceID
		}
		if edge.Relation == "derived_from" && byID[edge.SourceID].Kind == "fact" && byID[edge.SourceID].State == "confirmed" {
			supported[edge.TargetID] = true
		}
	}
	link := func(src int64, rel string, dst int64) {
		key := fmt.Sprintf("%d:%s:%d", src, rel, dst)
		if !seen[key] {
			graph.Edges = append(graph.Edges, aiapp.TaskGraphEdge{SourceID: src, TargetID: dst, Relation: rel})
			seen[key] = true
			graph.Projected = true
		}
	}
	phaseIntent := func(phase string) int64 {
		if id := phaseIntents[phase]; id != 0 {
			return id
		}
		purpose := codeapp.AuditPhasePurpose(phase)
		if purpose == "" || len(graph.Nodes) >= 2000 {
			return 0
		}
		var id int64
		for i, p := range codeapp.AuditPhases {
			if p == phase {
				id = -int64(i + 1)
			}
		}
		if id == 0 {
			return 0
		}
		state := "open"
		cp := states[phase]
		if cp.Status == "reviewed" || cp.Status == "not_applicable" {
			state = "done"
		}
		if cp.Status == "blocked" {
			state = "blocked"
		}
		payload, _ := json.Marshal(map[string]any{"summary": phase + " · " + purpose, "auditPhase": phase, "projectionSource": "已保存的审计阶段 / 源码证据 track", "note": "仅还原审计目的；阶段完成不代表不存在漏洞"})
		graph.Nodes = append(graph.Nodes, aiapp.TaskGraphNode{ID: id, Kind: "intent", State: state, Payload: payload, CreatedAt: cp.UpdatedAt, ReadOnly: true})
		phaseIntents[phase] = id
		link(root, "derived_from", id)
		return id
	}
	// Iterate only the saved nodes; projected facts are never inputs to recovery.
	stored := append([]aiapp.TaskGraphNode(nil), graph.Nodes...)
	for _, node := range stored {
		if node.Inherited || node.ReadOnly {
			continue
		}
		if node.Kind == "fact" && node.State == "confirmed" && producer[node.ID] == 0 {
			var p struct{ Summary string }
			if json.Unmarshal(node.Payload, &p) != nil {
				continue
			}
			// Only an explicit phase prefix is accepted; no time, keyword or
			// proximity heuristic is used to assign a fact to an audit purpose.
			for _, phase := range codeapp.AuditPhases {
				text := strings.TrimSpace(p.Summary)
				if strings.HasPrefix(text, phase+" ") || strings.HasPrefix(text, phase+":") || strings.HasPrefix(text, phase+"：") {
					if _, ok := states[phase]; ok {
						if id := phaseIntent(phase); id != 0 {
							link(id, "yields", node.ID)
						}
					}
					break
				}
			}
		}
		if node.Kind != "finding" || node.FindingID <= 0 || supported[node.ID] {
			continue
		}
		var payload struct {
			Evidence struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
		}
		if json.Unmarshal(node.Payload, &payload) != nil {
			continue
		}
		var evidence codeapp.CodeEvidence
		if json.Unmarshal([]byte(payload.Evidence.PoC), &evidence) != nil || evidence.Kind != codeapp.CodeAudit || evidence.RevisionID != revision || codeapp.AuditPhasePurpose(evidence.Track) == "" || evidence.Snippet == "" || evidence.Path == "" || evidence.StartLine < 1 || evidence.EndLine < evidence.StartLine {
			continue
		}
		intent := producer[node.ID]
		if intent == 0 {
			intent = phaseIntent(evidence.Track)
		}
		if intent == 0 || len(graph.Nodes) >= 2000 {
			graph.Truncated = true
			continue
		}
		// Negative IDs are view-only and cannot be mistaken for persisted IDs.
		factID := -node.ID - 100
		fact, _ := json.Marshal(map[string]any{"summary": fmt.Sprintf("源码证据 · %s:%d–%d", evidence.Path, evidence.StartLine, evidence.EndLine), "detail": evidence.Snippet, "evidence": fmt.Sprintf("revision=%s；SHA256=%s；%s:%d-%d", evidence.RevisionID, evidence.FileSHA256, evidence.Path, evidence.StartLine, evidence.EndLine), "confidence": "observed", "projectionSource": "已登记漏洞中的结构化源码证据", "sourceFindingNodeId": fmt.Sprint(node.ID)})
		graph.Nodes = append(graph.Nodes, aiapp.TaskGraphNode{ID: factID, Kind: "fact", State: "confirmed", Payload: fact, CreatedAt: node.CreatedAt, ReadOnly: true})
		link(intent, "yields", factID)
		link(factID, "derived_from", node.ID)
	}
}
