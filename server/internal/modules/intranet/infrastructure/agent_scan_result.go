package infrastructure

import (
	"encoding/json"
	"math/big"
	"time"

	"github.com/Autumn-27/norma/tool"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

// Keep model-facing polling independent of scope and option payload sizes. The
// full Scan remains available to storage and HTTP callers; evidence has its own
// paginated tool. Put lifecycle fields first even for smaller output budgets.
type scanToolSummary struct {
	ID                  string     `json:"id"`
	Status              string     `json:"status"`
	Phase               string     `json:"phase"`
	Mode                string     `json:"mode"`
	ProjectID           string     `json:"projectId"`
	TaskID              *int64     `json:"taskId,omitempty,string"`
	TargetCount         *big.Int   `json:"targetCount"`
	PortCount           int        `json:"portCount"`
	ObservationCount    int64      `json:"observationCount"`
	FindingCount        int64      `json:"findingCount"`
	CreatedAt           time.Time  `json:"createdAt"`
	StartedAt           *time.Time `json:"startedAt"`
	FinishedAt          *time.Time `json:"finishedAt"`
	EngineVersion       string     `json:"engineVersion"`
	Diagnostic          string     `json:"diagnostic"`
	DiagnosticTruncated bool       `json:"diagnosticTruncated,omitempty"`
}

func scanToolResult(scan *app.Scan) (tool.Result, error) {
	var targets []string
	var ports []int
	if err := json.Unmarshal(scan.Targets, &targets); err != nil {
		return tool.Errorf("扫描目标范围读取失败"), nil
	}
	if err := json.Unmarshal(scan.Ports, &ports); err != nil {
		return tool.Errorf("扫描端口范围读取失败"), nil
	}
	count := new(big.Int)
	if len(targets) > 0 {
		scope, err := app.NewTargetScope(targets)
		if err != nil {
			return tool.Errorf("扫描目标范围读取失败"), nil
		}
		count = scope.Count()
	}
	diagnostic, truncated := scanDiagnosticSummary(scan.Diagnostic)
	return result(scanToolSummary{
		ID: scan.ID, Status: scan.Status, Phase: scan.Phase, Mode: scan.Mode,
		ProjectID: scan.ProjectID, TaskID: scan.TaskID,
		TargetCount: count, PortCount: len(ports),
		ObservationCount: scan.ObservationCount, FindingCount: scan.FindingCount,
		CreatedAt: scan.CreatedAt, StartedAt: scan.StartedAt, FinishedAt: scan.FinishedAt,
		EngineVersion: scan.EngineVersion, Diagnostic: diagnostic, DiagnosticTruncated: truncated,
	})
}

func scanDiagnosticSummary(value string) (string, bool) {
	// JSON escaping can expand each rune to six bytes. This cap keeps even
	// escaped diagnostics well below the harness's 30,000-byte capture limit.
	const limit = 1024
	runes := []rune(value)
	if len(runes) <= limit {
		return value, false
	}
	const marker = "\n…（诊断已截断）…\n"
	remaining := limit - len([]rune(marker))
	head := remaining / 2
	return string(runes[:head]) + marker + string(runes[len(runes)-(remaining-head):]), true
}
