package application

import (
	"fmt"
	"strings"
)

const sourcePageLines = 200
const sourcePageBytes = 64 << 10

type SourcePage struct {
	Path             string `json:"path"`
	SHA256           string `json:"sha256"`
	StartLine        int    `json:"startLine"`
	EndLine          int    `json:"endLine"`
	RequestedEndLine int    `json:"requestedEndLine"`
	TotalLines       int    `json:"totalLines"`
	Content          string `json:"content"`
	HasMore          bool   `json:"hasMore"`
	NextStartLine    int    `json:"nextStartLine"`
	EOF              bool   `json:"eof"`
}

// ReadSourcePage returns complete lines only. A large requested range is a
// continuation request, not an error; no unreturned bytes count as read evidence.
func ReadSourcePage(file SourceFile, start, end int) (SourcePage, error) {
	out := SourcePage{Path: file.Path, SHA256: file.SHA256, StartLine: start, RequestedEndLine: end}
	if start < 1 || end < start {
		return out, fmt.Errorf("startLine 必须从 1 开始，endLine 不得小于 startLine")
	}
	if !file.Text {
		return out, fmt.Errorf("文件不是文本源码，请使用 source_tree 检查 text 标记")
	}
	lines := strings.Split(string(file.Content), "\n")
	out.TotalLines = len(lines)
	if start > out.TotalLines {
		return out, fmt.Errorf("startLine=%d 超出文件范围：共 %d 行", start, out.TotalLines)
	}
	end = min(end, out.TotalLines)
	var content strings.Builder
	for line := start; line <= end && line-start < sourcePageLines; line++ {
		length := len(lines[line-1])
		if line > start {
			length++ // Include the newline in the byte budget.
		}
		if content.Len()+length > sourcePageBytes {
			if line == start {
				return out, fmt.Errorf("第 %d 行单行超过 64 KiB，无法完整读取；请记录该行覆盖缺口，不得作为已阅读证据", line)
			}
			break
		}
		if line > start {
			content.WriteByte('\n')
		}
		content.WriteString(lines[line-1])
		out.EndLine = line
	}
	out.Content = content.String()
	out.HasMore = out.EndLine < end
	if out.HasMore {
		out.NextStartLine = out.EndLine + 1
	}
	out.EOF = out.EndLine == out.TotalLines
	return out, nil
}
