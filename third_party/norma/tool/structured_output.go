package tool

import (
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"
)

const structuredOutputKind = "tool_output_preview"

var previewKeyNormalizer = strings.NewReplacer("_", "", "-", "")

type structuredOutput struct {
	Kind           string `json:"kind"`
	Truncated      bool   `json:"truncated"`
	OriginalBytes  int    `json:"originalBytes"`
	FullOutputFile string `json:"fullOutputFile,omitempty"`
	Notice         string `json:"notice"`
	Preview        any    `json:"preview"`
}

// Large JSON must remain parseable, with lifecycle/error metadata independent
// of where the producer placed large arrays. This is shared by every tool and
// agent, including MCP/custom tools that do not provide their own summaries.
func structuredPreview(raw string, budget int, file string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') || !json.Valid([]byte(trimmed)) {
		return "", false
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(trimmed))
	decoder.UseNumber() // Never round large numeric resource IDs via float64.
	if err := decoder.Decode(&value); err != nil {
		return "", false
	}
	envelope := structuredOutput{
		Kind: structuredOutputKind, Truncated: true, OriginalBytes: len(raw), FullOutputFile: file,
		Notice: "Partial preview: arrays are sampled, long strings shortened, and fields may be omitted.",
	}
	for _, limits := range []previewLimits{
		{3, 512, 32, 6}, {2, 256, 24, 5}, {1, 128, 16, 4}, {0, 64, 12, 4}, {0, 32, 8, 3},
	} {
		envelope.Preview = previewValue(value, limits, 0)
		encoded, err := json.Marshal(envelope)
		if err == nil && len(encoded) <= budget {
			return string(encoded), true
		}
	}
	// Extremely small caller budgets can be smaller than the metadata envelope.
	return "", false
}

type previewLimits struct{ items, text, fields, depth int }

func previewValue(value any, limits previewLimits, depth int) any {
	switch value := value.(type) {
	case map[string]any:
		if depth >= limits.depth {
			return map[string]any{"type": "object", "totalFields": len(value), "omittedFields": len(value)}
		}
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := previewFieldPriority(keys[i]), previewFieldPriority(keys[j])
			if a != b {
				return a < b
			}
			return keys[i] < keys[j]
		})
		out := make(map[string]any)
		for _, key := range keys {
			// Dynamic object keys can themselves contain entire evidence blobs.
			// Omit them explicitly rather than breaking the JSON size bound.
			if len(key) > 128 {
				continue
			}
			if len(out) == limits.fields {
				break
			}
			out[key] = previewValue(value[key], limits, depth+1)
		}
		if len(keys) > len(out) {
			return map[string]any{"fields": out, "totalFields": len(keys), "omittedFields": len(keys) - len(out)}
		}
		return out
	case []any:
		n := min(len(value), limits.items)
		if depth >= limits.depth {
			n = 0
		}
		items := make([]any, 0, n)
		for _, item := range value[:n] {
			items = append(items, previewValue(item, limits, depth+1))
		}
		if n == len(value) {
			return items
		}
		return map[string]any{"totalItems": len(value), "items": items, "omittedItems": len(value) - n}
	case string:
		if len(value) <= limits.text {
			return value
		}
		return outputHead(value, limits.text/2) + "…[truncated]…" + outputTail(value, limits.text/2)
	default:
		return value
	}
}

func previewFieldPriority(key string) int {
	key = strings.ToLower(previewKeyNormalizer.Replace(key))
	switch key {
	case "status", "state", "phase", "id", "scanid", "taskid", "runid", "success", "done", "completed", "partial", "truncated", "hasmore", "error", "exitcode":
		return 0
	case "errors", "errormessage", "diagnostic", "message", "summary", "warnings", "warning", "run", "result", "data", "meta", "metadata", "coverage", "stats", "statistics", "counts", "count", "total", "cursor", "nextcursor", "startedat", "finishedat", "completedat":
		return 1
	}
	if strings.HasSuffix(key, "count") {
		return 1
	}
	return 2
}

// Bound by bytes without introducing broken UTF-8 at preview boundaries.
func outputHead(value string, size int) string {
	size = min(max(size, 0), len(value))
	for size > 0 && size < len(value) && !utf8.RuneStart(value[size]) {
		size--
	}
	return value[:size]
}

func outputTail(value string, size int) string {
	start := max(0, len(value)-max(size, 0))
	for start < len(value) && !utf8.RuneStart(value[start]) {
		start++
	}
	return value[start:]
}

func isStructuredPreview(raw string) bool {
	if len(raw) > defaultMaxOutput {
		return false
	}
	var marker struct {
		Kind      string `json:"kind"`
		Truncated bool   `json:"truncated"`
	}
	return json.Unmarshal([]byte(raw), &marker) == nil && marker.Kind == structuredOutputKind && marker.Truncated
}
