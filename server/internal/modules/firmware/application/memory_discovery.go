package application

// Independent from the persisted queue schema: an explicit resume upgrades
// discovery once without discarding the analyst's earlier evidence or reviews.
const memoryDiscoveryVersion = 1

func memoryClue(category string) bool {
	return oneOf(category, "wifi_input", "http_input", "memory_sink")
}

func (c *AuditCoverage) memoryQuery(r ToolRequest, category, label, evidence string) {
	c.query(r, label, evidence)
	id := requestID(r)
	item := c.Items[id]
	if memoryClue(category) {
		item.Category = category
		c.Items[id] = item
	}
}

func (c *AuditCoverage) discoverMemoryCandidate(id, artifactKind, literal string, offset int64, evidence string) {
	item := c.Items[id]
	// A file offset is never a virtual address. Raw images first need an
	// evidence-based processor/load model; scripts need their actual source.
	r := ToolRequest{Operation: "read", Path: item.Path, Offset: int(max(0, offset-64))}
	if literal != "" {
		item.Label = "复核输入长度、目标容量与写入边界：" + literal
	}
	if artifactKind == "binary" && literal != "" {
		r = ToolRequest{Operation: "search_strings", Path: item.Path, Query: literal, Backend: "ghidra"}
		c.memoryQuery(r, item.Category, "定位内存输入/写入线索的映射地址："+literal, evidence)
	}
	item.Request = &r
	c.Items[id] = item
}

func (c *AuditCoverage) memoryCode(path, caller, address, category, symbol, evidence string) {
	location, operation := caller, "analyze_function"
	if location == "" {
		location, operation = address, "disassemble"
	}
	if location == "" {
		return
	}
	r := ToolRequest{Operation: operation, Path: path, Backend: "ghidra"}
	if operation == "analyze_function" {
		r.Procedure = location
	} else {
		r.Address = location
	}
	id := coverageID("code", path, location)
	item := CoverageItem{ID: id, Kind: "code", Category: category, Path: path, Location: location,
		Label: "追踪输入→长度→容量→写入→边界：" + symbol, Request: &r, SourceEvidenceID: evidence}
	if existing, ok := c.Items[id]; ok {
		if existing.Request == nil {
			existing.Request = &r
		}
		if coveragePriority(item) < coveragePriority(existing) {
			existing.Category, existing.Label = category, item.Label
		}
		c.Items[id] = existing
		return
	}
	c.add(item)
}

func coveragePriority(item CoverageItem) int {
	switch {
	case item.Kind == "recovery":
		return 0
	case memoryClue(item.Category) && oneOf(item.Kind, "code", "query"):
		return 1
	case item.Kind == "code":
		return 2
	case item.Kind == "query" && item.Request != nil && item.Request.Offset == 0 && oneOf(item.Request.Operation, "triage", "security_map"):
		return 3
	case memoryClue(item.Category):
		return 4
	case item.Kind == "query":
		return 5
	case item.Kind == "candidate":
		return 6
	default:
		return 7
	}
}

func (c *AuditCoverage) UpgradeMemoryDiscovery() bool {
	if c.MemoryDiscoveryVersion >= memoryDiscoveryVersion {
		return false
	}
	c.MemoryDiscoveryVersion = memoryDiscoveryVersion
	c.Review = nil
	c.query(ToolRequest{Operation: "triage", Path: "firmware"}, "重新发现 Wi-Fi/HTTP 输入与内存写入线索", "")
	for id, item := range c.Items {
		if item.Kind == "query" && item.Request != nil && oneOf(item.Request.Operation, "triage", "security_map") {
			item.Status = "pending"
			c.Items[id] = item
		}
		if item.Kind == "code" && item.Request == nil && item.Location != "" {
			item.Request = &ToolRequest{Operation: "analyze_function", Path: item.Path, Procedure: item.Location, Backend: "ghidra"}
			c.Items[id] = item
		}
	}
	for _, surface := range []string{"wifi", "web", "binary"} {
		found := false
		for _, existing := range c.MemoryRecheck {
			found = found || existing == surface
		}
		if !found {
			c.MemoryRecheck = append(c.MemoryRecheck, surface)
		}
	}
	return true
}
