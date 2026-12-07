package application

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type FindingReportFields struct {
	Language         string `json:"language,omitempty"`
	CWE              string `json:"cwe,omitempty"`
	PoC              string `json:"poc,omitempty"`
	DefenseAnalysis  string `json:"defenseAnalysis,omitempty"`
	RuntimeNotes     string `json:"runtimeNotes,omitempty"`
	ExploitChain     string `json:"exploitChain,omitempty"`
	BusinessEvidence string `json:"businessEvidence,omitempty"`
	MemoryEvidence   string `json:"memoryEvidence,omitempty"`
}

func NormalizeFinding(in *CodeFindingInput) {
	in.Severity = strings.ToLower(strings.TrimSpace(in.Severity))
	aliases := map[string]string{"严重": "critical", "严重 (critical)": "critical", "高": "high", "高危": "high", "高危 (high)": "high", "中": "medium", "中危": "medium", "中危 (medium)": "medium", "低": "low", "低危": "low", "低危 (low)": "low", "信息": "info", "信息 (info)": "info"}
	if value, ok := aliases[in.Severity]; ok {
		in.Severity = value
	}
	in.Track = strings.ToUpper(strings.TrimSpace(in.Track))
	in.Verification = strings.TrimSpace(in.Verification)
}
func invalidEvidence(field, reason string) error {
	return fmt.Errorf("%w: %s %s", ErrInvalid, field, reason)
}

type CodeFindingInput struct {
	FindingReportFields
	IntentID       int64   `json:"intent_id,omitempty"`
	FactIDs        []int64 `json:"fact_ids,omitempty"`
	Name           string  `json:"name"`
	VulnClass      string  `json:"vulnclass"`
	Severity       string  `json:"severity"`
	Summary        string  `json:"summary"`
	Path           string  `json:"path"`
	StartLine      int     `json:"startLine"`
	EndLine        int     `json:"endLine"`
	Track          string  `json:"track"`
	Symbol         string  `json:"symbol"`
	EntryPoint     string  `json:"entryPoint"`
	Trace          string  `json:"trace"`
	Recommendation string  `json:"recommendation"`
	Verification   string  `json:"verification"`
}
type CodeEvidence struct {
	FindingReportFields
	Kind           string `json:"kind"`
	RevisionID     string `json:"revisionId"`
	FileSHA256     string `json:"fileSha256"`
	Fingerprint    string `json:"fingerprint"`
	Path           string `json:"path"`
	StartLine      int    `json:"startLine"`
	EndLine        int    `json:"endLine"`
	Snippet        string `json:"snippet"`
	Track          string `json:"track"`
	Symbol         string `json:"symbol"`
	EntryPoint     string `json:"entryPoint"`
	Trace          string `json:"trace"`
	Recommendation string `json:"recommendation"`
	Verification   string `json:"verification"`
}

func SourceLines(file SourceFile, start, end int) (string, error) {
	if !file.Text || start < 1 || end < start || end-start >= 200 {
		return "", ErrInvalid
	}
	lines := strings.Split(string(file.Content), "\n")
	if end > len(lines) {
		return "", ErrInvalid
	}
	text := strings.Join(lines[start-1:end], "\n")
	if len(text) > 64<<10 {
		return "", ErrInvalid
	}
	return text, nil
}

func PrepareEvidence(revision string, file SourceFile, in CodeFindingInput) (CodeEvidence, error) {
	for _, s := range []string{in.Name, in.VulnClass, in.Summary, in.Path, in.Track, in.Symbol, in.EntryPoint, in.Trace, in.Recommendation, in.Verification} {
		if !validText(s, 16000) {
			return CodeEvidence{}, invalidEvidence("字段", "超长、含 NUL 或不是有效 UTF-8")
		}
	}
	for field, value := range map[string]string{"name": in.Name, "vulnclass": in.VulnClass, "summary": in.Summary, "entryPoint": in.EntryPoint, "trace": in.Trace, "recommendation": in.Recommendation} {
		if strings.TrimSpace(value) == "" {
			return CodeEvidence{}, invalidEvidence(field, "不能为空")
		}
	}
	for field, value := range map[string]string{"language": in.Language, "cwe": in.CWE, "poc": in.PoC, "defenseAnalysis": in.DefenseAnalysis, "runtimeNotes": in.RuntimeNotes, "exploitChain": in.ExploitChain, "businessEvidence": in.BusinessEvidence, "memoryEvidence": in.MemoryEvidence} {
		if !validText(value, 16000) {
			return CodeEvidence{}, invalidEvidence(field, "最多 16000 字节，不能含 NUL")
		}
	}
	if strings.TrimSpace(in.PoC) != "" {
		poc, err := NormalizeAuditPoC(in.PoC)
		if err != nil {
			return CodeEvidence{}, err
		}
		in.PoC = poc
	}
	if len(in.Name) > 200 || len(in.VulnClass) > 200 {
		return CodeEvidence{}, invalidEvidence("name/vulnclass", "最多 200 字节")
	}
	if file.Path != in.Path || !ValidSourcePath(in.Path) {
		return CodeEvidence{}, invalidEvidence("path", "必须与 source_tree 的相对路径完全一致")
	}
	if in.StartLine < 1 || in.EndLine < in.StartLine || in.EndLine-in.StartLine >= 50 {
		return CodeEvidence{}, invalidEvidence("startLine/endLine", "从 1 开始，最多引用连续 50 行")
	}

	switch in.Severity {
	case "critical", "high", "medium", "low", "info":
	default:
		return CodeEvidence{}, invalidEvidence("severity", "允许 critical/high/medium/low/info")
	}
	switch in.Track {
	case "DATAFLOW", "AUTHZ", "STATE", "CONFIG", "MEMORY":
	default:
		return CodeEvidence{}, invalidEvidence("track", "允许 DATAFLOW/AUTHZ/STATE/CONFIG/MEMORY")
	}
	if in.Verification != "source_only" && in.Verification != "runtime_required" {
		return CodeEvidence{}, invalidEvidence("verification", "仅允许 source_only 或 runtime_required，不能声称已实测")
	}
	snippet, err := SourceLines(file, in.StartLine, in.EndLine)
	if err != nil {
		return CodeEvidence{}, invalidEvidence("startLine/endLine", "超出文件行数、文件不是文本或片段过大")
	}
	location := strings.TrimSpace(in.Symbol)
	if location == "" {
		location = "line:" + strconv.Itoa(in.StartLine)
	}
	identity, _ := json.Marshal([]string{in.Track, strings.ToLower(strings.TrimSpace(in.VulnClass)), in.Path, location, strings.TrimSpace(in.EntryPoint)})
	return CodeEvidence{FindingReportFields: in.FindingReportFields, Kind: CodeAudit, RevisionID: revision, FileSHA256: file.SHA256, Fingerprint: fmt.Sprintf("%x", sha256.Sum256(identity)), Path: in.Path, StartLine: in.StartLine, EndLine: in.EndLine, Snippet: snippet, Track: in.Track, Symbol: in.Symbol, EntryPoint: in.EntryPoint, Trace: in.Trace, Recommendation: in.Recommendation, Verification: in.Verification}, nil
}
