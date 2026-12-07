package agent

import (
	"encoding/json"
	"fmt"
)

func factIDsSchema() map[string]any {
	return map[string]any{"type": "array", "maxItems": 128, "items": map[string]any{"type": "integer", "minimum": 1}, "description": "支持本漏洞/提示的已记录事实节点 ID（record_fact 返回值），建立事实→结论链；不是工具证据 UUID 或意图 ID。无事实来源的人类提示可省略"}
}

func parseFactIDs(raw []json.RawMessage) ([]int64, error) {
	if len(raw) > 128 {
		return nil, fmt.Errorf("fact_ids 过多")
	}
	out := make([]int64, 0, len(raw))
	for _, value := range raw {
		id := pid(value)
		if id <= 0 {
			return nil, fmt.Errorf("fact_ids 必须是有效的事实节点 ID")
		}
		out = append(out, id)
	}
	return out, nil
}
