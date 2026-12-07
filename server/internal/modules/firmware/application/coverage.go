package application

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Coverage is an evidence-backed work queue, not a count of files mentioned by
// the model. Enumerating a component never marks it as reviewed.
type AuditCoverage struct {
	Version                int                     `json:"version"`
	MemoryDiscoveryVersion int                     `json:"memoryDiscoveryVersion,omitempty"`
	Items                  map[string]CoverageItem `json:"items"`
	Review                 *CoverageReview         `json:"review,omitempty"`
	MemoryRecheck          []string                `json:"memoryRecheck,omitempty"`
}
type CoverageItem struct {
	ID               string       `json:"id"`
	Kind             string       `json:"kind"`
	Category         string       `json:"category,omitempty"`
	Path             string       `json:"path"`
	Location         string       `json:"location,omitempty"`
	Label            string       `json:"label"`
	Status           string       `json:"status"`
	SourceEvidenceID string       `json:"sourceEvidenceId,omitempty"`
	Request          *ToolRequest `json:"request,omitempty"`
	Summary          string       `json:"summary,omitempty"`
	Limitations      string       `json:"limitations,omitempty"`
	EvidenceIDs      []string     `json:"evidenceIds,omitempty"`
}
type CoverageReview struct {
	Mode        string   `json:"mode,omitempty"`
	Revision    int64    `json:"revision"`
	Summary     string   `json:"summary"`
	Limitations string   `json:"limitations"`
	EvidenceIDs []string `json:"evidenceIds"`
}
type CoverageUpdate struct {
	Action      string   `json:"action"`
	Mode        string   `json:"mode,omitempty"`
	IDs         []string `json:"ids,omitempty"`
	Status      string   `json:"status,omitempty"`
	Summary     string   `json:"summary"`
	Limitations string   `json:"limitations"`
	EvidenceIDs []string `json:"evidenceIds"`
}

func Coverage(raw json.RawMessage) AuditCoverage {
	var a struct {
		AuditCoverage AuditCoverage `json:"auditCoverage"`
	}
	_ = json.Unmarshal(raw, &a)
	if a.AuditCoverage.Items == nil {
		a.AuditCoverage.Items = map[string]CoverageItem{}
	}
	return a.AuditCoverage
}
func NewCoverage() AuditCoverage {
	c := AuditCoverage{Version: 1, MemoryDiscoveryVersion: memoryDiscoveryVersion, Items: map[string]CoverageItem{}}
	c.query(ToolRequest{Operation: "triage", Path: "firmware"}, "扫描原件的 Wi-Fi/HTTP 输入、内存写入及敏感信息线索", "")
	return c
}
func coverageID(parts ...string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(parts, "\x00"))))[:32]
}

func triageCoverageID(kind, path, category string, offset int64) string {
	return coverageID(kind, path, category, fmt.Sprint(offset))
}

// Parser-local IDs (including those in cached indexes) used a different hash
// encoding from the durable queue. Present the actual review ID in new evidence
// so the agent need not rediscover it in a second, potentially paged tool call.
// Original parser IDs remain available as scanId; existing evidence is immutable.
func normalizeTriageIDs(payload map[string]json.RawMessage) {
	var rows []map[string]json.RawMessage
	if json.Unmarshal(payload["items"], &rows) != nil || len(rows) == 0 {
		return
	}
	for _, row := range rows {
		var kind, path, category, id string
		var offset int64
		_ = json.Unmarshal(row["kind"], &kind)
		_ = json.Unmarshal(row["path"], &path)
		_ = json.Unmarshal(row["category"], &category)
		_ = json.Unmarshal(row["id"], &id)
		_ = json.Unmarshal(row["offset"], &offset)
		if path == "" || !oneOf(kind, "component", "candidate", "gap") {
			continue
		}
		canonical := triageCoverageID(kind, path, category, offset)
		if id != "" && id != canonical {
			row["scanId"] = row["id"]
		}
		row["id"], _ = json.Marshal(canonical)
	}
	payload["items"], _ = json.Marshal(rows)
}
func requestID(r ToolRequest) string {
	if r.Path == "" {
		r.Path = "firmware"
	}
	// Backends are interchangeable for an enumeration, but every page matters.
	r.Backend = ""
	r.DecompileSeconds = 0
	data, _ := json.Marshal(r)
	return coverageID("query", string(data))
}
func (c *AuditCoverage) add(item CoverageItem) {
	if _, exists := c.Items[item.ID]; !exists {
		item.Status = "pending"
		c.Items[item.ID] = item
	}
}
func (c *AuditCoverage) query(r ToolRequest, label, evidence string) {
	if r.Path == "" {
		r.Path = "firmware"
	}
	c.add(CoverageItem{ID: requestID(r), Kind: "query", Path: r.Path, Label: label, Request: &r, SourceEvidenceID: evidence})
}

func evidenceRequest(e Evidence) ToolRequest {
	if e.Request != nil {
		return *e.Request
	}
	var payload struct {
		Request  ToolRequest `json:"request"`
		Artifact string      `json:"artifact"`
	}
	_ = json.Unmarshal(e.Payload, &payload)
	r := payload.Request
	if r.Operation == "" {
		r.Operation = e.Tool
	}
	if r.Path == "" {
		r.Path = payload.Artifact
	}
	if r.Path == "" {
		r.Path = "firmware"
	}
	return r
}

// Observe is deterministic and replayable from immutable tool evidence. It
// closes only executed queries; human/model judgements remain separate.
func (c *AuditCoverage) Observe(e Evidence) {
	r := evidenceRequest(e)
	if r.Path == "" {
		r.Path = "firmware"
	}
	var p struct {
		HasMore            bool   `json:"hasMore"`
		NextOffset         int    `json:"nextOffset"`
		OutputDirectory    string `json:"outputDirectory"`
		RecursiveDirectory string `json:"recursiveDirectory"`
		ProgramPath        string `json:"programPath"`
		Items              []struct {
			ID, Kind, Category, Path, Label, Reason, Query, ArtifactKind string
			Offset                                                       int64
		} `json:"items"`
		Result             json.RawMessage `json:"result"`
		AnalysisIncomplete bool            `json:"analysisIncomplete"`
	}
	_ = json.Unmarshal(e.Payload, &p)
	usable := oneOf(e.Status, "complete", "partial")
	query := c.Items[requestID(r)]
	if item, ok := c.Items[requestID(r)]; ok && usable {
		item.Status = "observed"
		item.EvidenceIDs = []string{e.ID}
		c.Items[item.ID] = item
	}
	if r.Operation == "extract" {
		for _, root := range []string{p.OutputDirectory, p.RecursiveDirectory} {
			if root != "" {
				c.query(ToolRequest{Operation: "triage", Path: root}, "扫描解包产物（组件、凭证候选与读取缺口）", e.ID)
			}
		}
	}
	if usable && r.Operation == "triage" {
		for _, row := range p.Items {
			kind := row.Kind
			if !oneOf(kind, "component", "candidate", "gap") {
				continue
			}
			id := triageCoverageID(kind, row.Path, row.Category, row.Offset)
			c.add(CoverageItem{ID: id, Kind: kind, Category: row.Category, Path: row.Path, Location: fmt.Sprintf("file offset 0x%x", row.Offset), Label: row.Label, SourceEvidenceID: e.ID})
			if kind == "candidate" && memoryClue(row.Category) {
				c.discoverMemoryCandidate(id, row.ArtifactKind, row.Query, row.Offset, e.ID)
			}
			if kind == "component" && row.Category == "binary" {
				c.query(ToolRequest{Operation: "security_map", Path: row.Path}, "建立二进制输入入口与危险操作调用清单", e.ID)
			}
		}
	}
	if usable && p.ProgramPath != "" {
		c.query(ToolRequest{Operation: "triage", Path: p.ProgramPath}, "登记分析模型及内嵌候选", e.ID)
		c.query(ToolRequest{Operation: "security_map", Path: p.ProgramPath}, "建立转换后程序的输入/危险操作清单", e.ID)
	}
	var detail struct {
		HasMore            bool                                                 `json:"hasMore"`
		NextOffset         int                                                  `json:"nextOffset"`
		AnalysisIncomplete bool                                                 `json:"analysisIncomplete"`
		Sites              []struct{ Address, Caller, Category, Symbol string } `json:"sites"`
		Matches            []struct{ Address string }                           `json:"matches"`
		References         []struct {
			From     string                    `json:"from"`
			Function *struct{ Address string } `json:"function"`
		} `json:"references"`
	}
	_ = json.Unmarshal(p.Result, &detail)
	if usable && r.Operation == "security_map" {
		for _, site := range detail.Sites {
			category := site.Category
			if category == "sink" {
				category = "memory_sink"
			}
			c.memoryCode(r.Path, site.Caller, site.Address, category, site.Symbol, e.ID)
		}
	}
	if usable && memoryClue(query.Category) {
		switch r.Operation {
		case "search_strings":
			for _, match := range detail.Matches {
				if match.Address != "" {
					c.memoryQuery(ToolRequest{Operation: "xrefs", Path: r.Path, Address: match.Address, Backend: "ghidra"}, query.Category, "追踪输入/写入线索的代码引用："+r.Query, e.ID)
				}
			}
		case "xrefs":
			for _, ref := range detail.References {
				caller := ""
				if ref.Function != nil {
					caller = ref.Function.Address
				}
				c.memoryCode(r.Path, caller, ref.From, query.Category, "字符串引用", e.ID)
			}
		}
	}
	// Only exhaustive enumerations create page obligations. Search terms and
	// raw byte reads are deliberately selected windows, not whole-file audits.
	exhaustive := oneOf(r.Operation, "triage", "security_map", "list_procedures", "files", "analyze_function", "disassemble", "xrefs") || r.Operation == "search_strings" && memoryClue(query.Category)
	if usable && exhaustive && !(r.Operation == "analyze_function" && (p.AnalysisIncomplete || detail.AnalysisIncomplete)) {
		if detail.HasMore {
			p.HasMore = true
			p.NextOffset = detail.NextOffset
		}
		if p.HasMore && p.NextOffset > r.Offset {
			next := r
			next.Offset = p.NextOffset
			c.memoryQuery(next, query.Category, "继续读取下一页；目录或摘要不等于审计完成", e.ID)
		}
	}
	if r.Operation == "analyze_function" && (!usable || p.AnalysisIncomplete || detail.AnalysisIncomplete) {
		location := r.Procedure
		if location == "" {
			location = r.Address
		}
		if location == "" {
			return
		}
		next := ToolRequest{Operation: "disassemble", Path: r.Path, Procedure: r.Procedure, Address: r.Address, Backend: "ghidra"}
		c.add(CoverageItem{ID: coverageID("recovery", r.Path, location), Kind: "recovery", Path: r.Path, Location: location, Label: "反编译未完成：检查独立反汇编、交叉引用和函数边界", Request: &next, SourceEvidenceID: e.ID})
	}
}

func (c AuditCoverage) Pending() []CoverageItem {
	out := []CoverageItem{}
	for _, item := range c.Items {
		if item.Status == "pending" {
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if coveragePriority(out[i]) != coveragePriority(out[j]) {
			return coveragePriority(out[i]) < coveragePriority(out[j])
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].ID < out[j].ID
	})
	return out
}
func (c AuditCoverage) Counts() map[string]int {
	out := map[string]int{"pending": 0, "observed": 0, "reviewed": 0, "risk": 0, "false_positive": 0, "not_applicable": 0, "blocked": 0}
	for _, item := range c.Items {
		out[item.Status]++
	}
	return out
}
func (c AuditCoverage) ValidateCompletion(revision int64) error {
	if c.Version == 0 {
		return fmt.Errorf("请先 firmware_workflow start 建立组件与候选审计清单")
	}
	if pending := c.Pending(); len(pending) > 0 {
		return fmt.Errorf("仍有 %d 项组件/候选/枚举或恢复工作未处理；用 firmware_coverage 查看，不能以已写检查结论代替分析", len(pending))
	}
	if c.Review == nil || c.Review.Revision != revision {
		return fmt.Errorf("请在所有分析、检查和发现保存后调用 firmware_coverage action=finalize 复核遗漏；证据变化后须重新复核")
	}
	if c.Review.Mode == "partial" {
		return fmt.Errorf("当前为阶段报告，不能作为完整审计或目标达成证明；继续分析后重新最终复核")
	}
	return nil
}

// A checkpoint can deliver existing results without erasing pending work or
// proving the audit goal. Any subsequent evidence/check invalidates its revision.
func (c AuditCoverage) ValidateReport(revision int64) error {
	if c.Version > 0 && c.Review != nil && c.Review.Mode == "partial" && c.Review.Revision == revision {
		return nil
	}
	return c.ValidateCompletion(revision)
}

func (c *AuditCoverage) Apply(update CoverageUpdate, evidence []Evidence, revision int64) error {
	if !oneOf(update.Action, "review", "finalize") || !oneOf(update.Mode, "", "final", "partial") || update.Action != "finalize" && update.Mode != "" || strings.TrimSpace(update.Summary) == "" || strings.TrimSpace(update.Limitations) == "" || !ValidText(update.Summary, 8000) || !ValidText(update.Limitations, 8000) || len(update.EvidenceIDs) == 0 || len(update.EvidenceIDs) > 20 {
		return ErrInvalid
	}
	byID := map[string]Evidence{}
	for _, e := range evidence {
		byID[e.ID] = e
	}
	for _, id := range update.EvidenceIDs {
		if _, ok := byID[id]; !ok {
			return fmt.Errorf("复核必须引用本任务证据")
		}
	}
	if update.Action == "finalize" {
		if c.Version == 0 || update.Mode != "partial" && (len(c.Pending()) > 0 || len(c.MemoryRecheck) > 0) {
			return fmt.Errorf("尚有未处理的组件、候选、分页或恢复工作，不能最终复核；继续处理待办，确需阶段交付时用 firmware_report mode=partial 并说明 reason，待办会保留")
		}
		c.Review = &CoverageReview{Mode: update.Mode, Revision: revision, Summary: update.Summary, Limitations: update.Limitations, EvidenceIDs: update.EvidenceIDs}
		return nil
	}
	if len(update.IDs) == 0 || len(update.IDs) > 20 || !oneOf(update.Status, "reviewed", "risk", "false_positive", "not_applicable", "blocked") {
		return ErrInvalid
	}
	for _, id := range update.IDs {
		item, ok := c.Items[id]
		if !ok {
			return fmt.Errorf("待办 ID %s 不存在：请使用 firmware_coverage 返回的 id；历史 triage 的扫描 ID 和证据 UUID 不是待办 ID", id)
		}
		if item.Kind == "query" && update.Status != "blocked" {
			return fmt.Errorf("枚举页只能通过真实工具调用完成；不能人工标记已读")
		}
		matched, code, read, failed, alternative := false, false, false, false, false
		for _, evidenceID := range update.EvidenceIDs {
			e := byID[evidenceID]
			r := evidenceRequest(e)
			if r.Path != item.Path {
				continue
			}
			matched = true
			usable := oneOf(e.Status, "complete", "partial")
			code = code || usable && oneOf(e.Tool, "analyze_function", "disassemble")
			read = read || usable && e.Tool == "read"
			failed = failed || !usable || strings.Contains(string(e.Payload), `"analysisIncomplete":true`) || strings.Contains(string(e.Payload), `"analysisIncomplete": true`)
			alternative = alternative || e.ID != item.SourceEvidenceID && oneOf(e.Tool, "disassemble", "recover_function", "analyze_function", "read", "extract", "prepare_program", "languages", "search_procedures")
		}
		if !matched {
			return fmt.Errorf("复核证据必须对应待办产物 %s", item.Path)
		}
		if update.Status == "blocked" {
			if item.Kind == "query" {
				executedFailure := false
				for _, eid := range update.EvidenceIDs {
					e := byID[eid]
					if item.Request != nil && requestID(evidenceRequest(e)) == requestID(*item.Request) && !oneOf(e.Status, "complete", "partial") {
						executedFailure = true
					}
				}
				if !executedFailure {
					return fmt.Errorf("枚举受阻必须有该查询页的实际失败证据")
				}
			} else if !alternative || item.Kind == "recovery" && !failed {
				return fmt.Errorf("受阻需有对应产物的进一步静态尝试；一次失败或字符串搜索不足以结束")
			}
		} else if item.Kind == "recovery" || item.Kind == "code" || item.Kind == "component" && item.Category == "binary" {
			if !code {
				return fmt.Errorf("二进制/恢复复核必须引用反编译或独立反汇编；枚举不算分析")
			}
		} else if !read && !code {
			return fmt.Errorf("候选与文件复核需读取上下文或引用代码证据；扫描命中不等于确认")
		}
	}
	for _, id := range update.IDs {
		item := c.Items[id]
		item.Status = update.Status
		item.Summary = update.Summary
		item.Limitations = update.Limitations
		item.EvidenceIDs = append([]string(nil), update.EvidenceIDs...)
		c.Items[id] = item
	}
	c.Review = nil
	return nil
}
