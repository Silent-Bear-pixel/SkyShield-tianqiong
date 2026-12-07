package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/norma/tool"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func (s *Scanner) connection(ctx context.Context, p app.Project) (airuntime.MCPConfig, error) {
	if s.Resolve == nil || p.BloodhoundMCPID == "" {
		return airuntime.MCPConfig{}, app.ErrUnavailable
	}
	configs, e := s.Resolve(ctx, p.OwnerUserID, app.Kind)
	if e != nil {
		return airuntime.MCPConfig{}, e
	}
	for _, c := range configs {
		if c.ID == p.BloodhoundMCPID {
			return c, nil
		}
	}
	return airuntime.MCPConfig{}, app.ErrUnavailable
}
func (s *Scanner) BloodhoundStatus(ctx context.Context, p app.Project) (app.Capability, error) {
	c, e := s.connection(ctx, p)
	if e != nil {
		return app.Capability{Message: "项目未绑定可用的 BloodHound 连接"}, nil
	}
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if c.Env["BLOODHOUND_DOMAIN"] != "" {
		client, e := newBloodhoundHTTP(c)
		if e != nil {
			return app.Capability{Message: e.Error()}, nil
		}
		defer client.client.CloseIdleConnections()
		_, e = client.request(check, "GET", "/api/v2/self", nil, "application/json")
		if e != nil {
			return app.Capability{Message: e.Error()}, nil
		}
		return app.Capability{Ready: true, Message: "BloodHound 已连接"}, nil
	}
	client, e := s.Connect(check, p.OwnerUserID, c)
	if e != nil {
		return app.Capability{Message: "BloodHound MCP 连接失败，请检查配置和访问权限"}, nil
	}
	defer client.Close()
	items, e := client.Tools(check)
	if e != nil {
		return app.Capability{Message: "无法读取 BloodHound 工具"}, nil
	}
	for _, t := range items {
		if toolNamed(t, "cypher_query") {
			return app.Capability{Ready: true, Message: "BloodHound MCP 已连接"}, nil
		}
	}
	return app.Capability{Message: "连接未提供 cypher_query 工具"}, nil
}
func toolNamed(t tool.CoreTool, name string) bool {
	return t.Name() == name || strings.HasSuffix(t.Name(), "__"+name) || strings.HasSuffix(t.Name(), "_"+name)
}
func (s *Scanner) bloodhound(ctx context.Context, p app.Project, scan app.Scan, progress func(string)) (app.ScanOutput, error) {
	out := app.ScanOutput{EngineVersion: "BloodHound MCP"}
	config, e := s.connection(ctx, p)
	if e != nil {
		return out, e
	}
	if len(scan.InputPayload) > 0 {
		if e = app.ValidateDirectoryUpload(scan.InputFilename, scan.InputPayload, p.DomainSID); e != nil {
			return out, e
		}
		client, e := newBloodhoundHTTP(config)
		if e != nil {
			return out, e
		}
		defer client.client.CloseIdleConnections()
		progress("向 BloodHound 导入域数据")
		if e = client.ingest(ctx, scan.InputFilename, scan.InputPayload, progress); e != nil {
			return out, e
		}
	}
	progress("读取域对象与权限关系")
	client, e := s.Connect(ctx, p.OwnerUserID, config)
	if e != nil {
		return out, errors.New("BloodHound MCP 无法连接，请检查服务状态和 API 令牌")
	}
	defer client.Close()
	tools, e := client.Tools(ctx)
	if e != nil {
		return out, errors.New("无法读取 BloodHound MCP 工具")
	}
	var queryTool tool.CoreTool
	for _, t := range tools {
		if toolNamed(t, "cypher_query") {
			queryTool = t
			break
		}
	}
	if queryTool == nil {
		return out, errors.New("BloodHound MCP 缺少 cypher_query")
	}
	queries, e := directoryQueries(p.DomainSID)
	if e != nil {
		return out, e
	}
	graph := app.DirectoryGraph{Nodes: []app.GraphNode{}, Edges: []app.GraphEdge{}, ObservedAt: time.Now().UTC()}
	for _, query := range queries {
		raw, _ := json.Marshal(map[string]any{"info_type": "run", "query": query, "include_properties": true})
		result, e := queryTool.Call(ctx, raw, nil)
		if e != nil || result.IsError {
			return out, errors.New("BloodHound 查询失败，请检查连接及查询权限")
		}
		part, e := parseDirectory([]byte(result.Flatten()), p.DomainSID)
		if e != nil {
			return out, e
		}
		mergeDirectory(&graph, part)
	}
	out.Graph = &graph
	out.Incomplete = graph.Truncated
	if graph.Truncated {
		out.Diagnostic = "域图超过展示上限（300 个对象、1000 条关系），当前仅保留部分关系；不能据此判断整个域无风险。"
	}
	if len(graph.Nodes) == 0 {
		out.Diagnostic = "连接正常，但项目域内没有可用对象。请导入该域的 SharpHound 数据并检查域 SID。"
	}
	return out, nil
}
func directoryQueries(sid string) ([]string, error) {
	// Reuse domain validation: neither prompts nor imported data supply Cypher.
	_, e := app.NormalizeProject(app.CreateProject{DisplayName: "query", OrganizationID: 1, CIDRs: []string{"127.0.0.1"}, BloodhoundMCPID: "00000000-0000-0000-0000-000000000001", DomainSID: sid})
	if e != nil {
		return nil, e
	}
	scope := func(v string) string {
		return fmt.Sprintf("(%s.domainsid = '%s' OR %s.objectid = '%s')", v, sid, v, sid)
	}
	return []string{"MATCH (n) WHERE " + scope("n") + " RETURN n LIMIT 301", "MATCH p=(a)-[r]->(b) WHERE " + scope("a") + " AND " + scope("b") + " RETURN p LIMIT 1001"}, nil
}
func parseDirectory(raw []byte, sid string) (app.DirectoryGraph, error) {
	out := app.DirectoryGraph{Nodes: []app.GraphNode{}, Edges: []app.GraphEdge{}}
	type node struct {
		Label, Kind, ObjectID string
		Properties            map[string]any
	}
	var response struct {
		Success bool
		Data    struct {
			Nodes json.RawMessage
			Edges []struct{ Source, Target, Label, Kind string }
		}
	}
	if len(raw) > 8<<20 || json.Unmarshal(raw, &response) != nil || !response.Success {
		return out, errors.New("BloodHound 返回错误或无效的图数据")
	}
	nodes := map[string]node{}
	// The upstream MCP maps CE's no-results 404 to nodes:[], while populated
	// responses use an object keyed by graph node ID. Accept only the empty list.
	if !bytes.Equal(bytes.TrimSpace(response.Data.Nodes), []byte("[]")) {
		if len(response.Data.Nodes) == 0 || json.Unmarshal(response.Data.Nodes, &nodes) != nil {
			return out, errors.New("BloodHound 返回无效的节点集合")
		}
	}
	for id, n := range nodes {
		domain, _ := n.Properties["domainsid"].(string)
		object, _ := n.Properties["objectid"].(string)
		if object == "" {
			object = n.ObjectID
		}
		if domain != sid && object != sid {
			return out, errors.New("BloodHound 返回了项目域范围外的对象")
		}
		details := map[string]any{}
		for _, key := range []string{"objectid", "domainsid", "name", "enabled", "operatingsystem", "hasspn", "dontreqpreauth", "unconstraineddelegation", "admincount", "system_tags"} {
			if v, ok := n.Properties[key]; ok {
				details[key] = v
			}
		}
		details["objectid"] = object
		out.Nodes = append(out.Nodes, app.GraphNode{ID: id, Label: n.Label, Kind: n.Kind, Details: details})
	}
	for i, e := range response.Data.Edges {
		kind := e.Kind
		if kind == "" {
			kind = e.Label
		}
		out.Edges = append(out.Edges, app.GraphEdge{ID: fmt.Sprintf("%s:%s:%s:%d", e.Source, kind, e.Target, i), Source: e.Source, Target: e.Target, Kind: kind, Label: e.Label})
	}
	return out, nil
}
func mergeDirectory(out *app.DirectoryGraph, part app.DirectoryGraph) {
	nodes := map[string]app.GraphNode{}
	edges := map[string]app.GraphEdge{}
	for _, n := range append(out.Nodes, part.Nodes...) {
		nodes[n.ID] = n
	}
	for _, e := range append(out.Edges, part.Edges...) {
		edges[e.Source+":"+e.Kind+":"+e.Target] = e
	}
	ids := []string{}
	for id := range nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > 300 {
		out.Truncated = true
		ids = ids[:300]
	}
	out.Nodes = []app.GraphNode{}
	keep := map[string]bool{}
	for _, id := range ids {
		out.Nodes = append(out.Nodes, nodes[id])
		keep[id] = true
	}
	keys := []string{}
	for key := range edges {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out.Edges = []app.GraphEdge{}
	for _, key := range keys {
		e := edges[key]
		if !keep[e.Source] || !keep[e.Target] || len(out.Edges) >= 1000 {
			out.Truncated = true
			continue
		}
		e.ID = key
		out.Edges = append(out.Edges, e)
	}
}
