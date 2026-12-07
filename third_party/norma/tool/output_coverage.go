package tool

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

func outputSnapshotIDs(root *os.Root) ([]string, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".meta.json")
		if ok && validOutputID(id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

type outputIndexItem struct {
	ID       string         `json:"outputId"`
	Source   string         `json:"sourceTool"`
	Size     int64          `json:"totalBytes"`
	Coverage OutputCoverage `json:"coverage"`
}

func outputIndex(root *os.Root, after string, budget int) (string, error) {
	if after != "" && !validOutputID(after) {
		return "", fmt.Errorf("invalid afterId")
	}
	ids, err := outputSnapshotIDs(root)
	if err != nil {
		return "", err
	}
	page := struct {
		Kind  string            `json:"kind"`
		Items []outputIndexItem `json:"items"`
		Next  string            `json:"nextAfterId,omitempty"`
		More  bool              `json:"hasMore"`
	}{Kind: "tool_output_index", Items: []outputIndexItem{}}
	for _, id := range ids {
		if id <= after {
			continue
		}
		meta, err := loadSnapshot(root, id)
		if err != nil {
			return "", fmt.Errorf("output %s coverage unavailable: %w", id, err)
		}
		item := outputIndexItem{id, meta.Source, meta.Size, outputCoverage(meta, meta.Returned)}
		page.Items = append(page.Items, item)
		page.Next, page.More = id, id != ids[len(ids)-1]
		b, _ := json.Marshal(page)
		if len(b) > budget || len(page.Items) > 16 {
			page.Items = page.Items[:len(page.Items)-1]
			if len(page.Items) == 0 {
				return "", fmt.Errorf("remaining context cannot hold one output index entry")
			}
			page.Next, page.More = page.Items[len(page.Items)-1].ID, true
			break
		}
	}
	b, _ := json.Marshal(page)
	return string(b), nil
}

// UnreadNotice survives compaction and process/session recreation. It describes
// delivery coverage only: neither a preview nor a page read is evidence that
// the model actually analyzed the records. The final answer must expose gaps.
func (s *OutputStore) UnreadNotice() string {
	unlock := s.lock()
	defer unlock()
	root, err := s.open(false)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		return "工具结果覆盖记录不可读取，无法确认完整结果是否均已提供给模型。"
	}
	defer root.Close()
	ids, err := outputSnapshotIDs(root)
	if err != nil {
		return "工具结果覆盖记录不可读取，无法确认完整结果是否均已提供给模型。"
	}
	count, unknown, unread := 0, 0, int64(0)
	var examples []string
	for _, id := range ids {
		meta, err := loadSnapshot(root, id)
		if err != nil {
			unknown++
			continue
		}
		c := outputCoverage(meta, meta.Returned)
		if c.UnreadBytes == 0 {
			continue
		}
		count++
		unread += c.UnreadBytes
		if len(examples) < 5 {
			examples = append(examples, fmt.Sprintf("%s（%s，未读取 %d 字节）", id, meta.Source, c.UnreadBytes))
		}
	}
	if count == 0 && unknown == 0 {
		return ""
	}
	note := fmt.Sprintf("工具结果覆盖说明：本会话仍有 %d 份输出、%d 字节尚未完整读取，这些内容不能视为已分析；已返回的内容也不自动等于已分析。", count, unread)
	if len(examples) > 0 {
		note += " 未读取输出：" + strings.Join(examples, "；") + "。"
	}
	if unknown > 0 {
		note += fmt.Sprintf("另有 %d 份输出的覆盖记录不可用。", unknown)
	}
	return note + " 可用 ReadToolOutput 查询完整索引及未读取范围，再按 nextOffset 继续读取。"
}

// AnnotateAnswer also covers hosts that replace a model's final text with a
// previously saved report. Replacing text must not discard coverage gaps.
func (s *OutputStore) AnnotateAnswer(answer string) string {
	if note := s.UnreadNotice(); note != "" && !strings.Contains(answer, note) {
		return answer + "\n\n" + note
	}
	return answer
}
