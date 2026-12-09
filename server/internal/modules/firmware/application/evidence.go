package application

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type Evidence struct {
	Request      *ToolRequest    `json:"-" gorm:"-"`
	ID           string          `json:"id"`
	RunID        string          `json:"runId"`
	Tool         string          `json:"tool"`
	Status       string          `json:"status"`
	TargetSHA256 string          `json:"targetSha256"`
	SHA256       string          `json:"sha256"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	CreatedAt    time.Time       `json:"createdAt"`
}
type Finding struct {
	ID             string   `json:"id,omitempty"`
	Name           string   `json:"name"`
	Category       string   `json:"category"`
	Severity       string   `json:"severity"`
	Confidence     string   `json:"confidence"`
	Description    string   `json:"description"`
	Cause          string   `json:"cause"`
	EvidenceIDs    []string `json:"evidenceIds"`
	FactIDs        []int64  `json:"factIds,omitempty"`
	Location       string   `json:"location"`
	Impact         string   `json:"impact"`
	PoC            string   `json:"poc"`
	Recommendation string   `json:"recommendation"`
	Verification   string   `json:"verification"`
	ExploitChain   string   `json:"exploitChain"`
	RuntimeNotes   string   `json:"runtimeNotes"`

	// TaskReport is read from the linked AI finding, never from tool input or
	// the immutable firmware evidence JSON.
	TaskReport *FindingReport `json:"-"`
}

func (f Finding) Validate() error {
	for _, s := range []string{f.Name, f.Category, f.Description, f.Cause, f.Location, f.Impact, f.PoC, f.Recommendation, f.RuntimeNotes} {
		if strings.TrimSpace(s) == "" || !ValidText(s, 16000) {
			return fmt.Errorf("%w：发现需完整填写原因、位置、影响、复现材料、修复及待验证说明", ErrInvalid)
		}
	}
	if !oneOf(f.Severity, "critical", "high", "medium", "low", "info") || !oneOf(f.Confidence, "high", "medium", "low") || !oneOf(f.Verification, "static_only", "runtime_required") || len(f.EvidenceIDs) == 0 || len(f.EvidenceIDs) > 20 {
		return ErrInvalid
	}
	for _, id := range f.EvidenceIDs {
		if !ValidID(id) {
			return ErrInvalid
		}
	}
	return nil
}
func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if v == s {
			return true
		}
	}
	return false
}

type CheckResult struct {
	CheckID     string   `json:"checkId"`
	Status      string   `json:"status"`
	Reason      string   `json:"reason"`
	EvidenceIDs []string `json:"evidenceIds"`
}

func (c CheckResult) Validate() error {
	if !KnownCheck(c.CheckID) || !oneOf(c.Status, "pass", "fail", "unknown", "not_applicable") || strings.TrimSpace(c.Reason) == "" || !ValidText(c.Reason, 8000) || len(c.EvidenceIDs) > 20 {
		return ErrInvalid
	}
	if oneOf(c.Status, "pass", "fail") && len(c.EvidenceIDs) == 0 {
		return fmt.Errorf("%w：通过或不通过必须引用本任务工具证据", ErrInvalid)
	}
	for _, id := range c.EvidenceIDs {
		if !ValidID(id) {
			return ErrInvalid
		}
	}
	return nil
}

type ToolRequest struct {
	Operation        string            `json:"operation"`
	Path             string            `json:"path"`
	Query            string            `json:"query,omitempty"`
	Offset           int               `json:"offset,omitempty"`
	Procedure        string            `json:"procedure,omitempty"`
	Address          string            `json:"address,omitempty"`
	Architecture     string            `json:"architecture,omitempty"`
	EntryPoint       string            `json:"entryPoint,omitempty"`
	Format           string            `json:"format,omitempty"`
	Backend          string            `json:"backend,omitempty"`
	BaseAddress      string            `json:"baseAddress,omitempty"`
	InstructionSet   string            `json:"instructionSet,omitempty"`
	ABI              string            `json:"abi,omitempty"`
	Reason           string            `json:"reason,omitempty"`
	MemoryMap        []MemoryRegion    `json:"memoryMap,omitempty"`
	LanguageID       string            `json:"languageId,omitempty"`
	CompilerSpecID   string            `json:"compilerSpecId,omitempty"`
	ContextRegisters map[string]string `json:"contextRegisters,omitempty"`
	Length           int64             `json:"length,omitempty"`
	DecompileSeconds int               `json:"decompileSeconds,omitempty"`
}

type MemoryRegion struct {
	Address     string `json:"address"`
	Size        int64  `json:"size"`
	Offset      *int64 `json:"offset,omitempty"`
	Permissions string `json:"permissions,omitempty"`
}
type Capability struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Detail    string `json:"detail"`
}
