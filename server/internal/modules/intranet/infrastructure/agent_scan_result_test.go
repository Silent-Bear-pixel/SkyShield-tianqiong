package infrastructure

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

type scanResultTestStore struct {
	app.Store
	project app.Project
	scan    app.Scan
}

func (s *scanResultTestStore) ExecutionProject(context.Context, airuntime.TaskExecution) (*app.Project, error) {
	return &s.project, nil
}

func (s *scanResultTestStore) GetProject(context.Context, int, string, bool) (*app.Project, error) {
	return &s.project, nil
}

func (s *scanResultTestStore) CreateScan(_ context.Context, _ int, _ app.Project, in app.CreateScan) (*app.Scan, error) {
	s.scan.Targets, _ = json.Marshal(in.Targets)
	s.scan.Ports, _ = json.Marshal(in.Ports)
	s.scan.Options, _ = json.Marshal(in.Options)
	s.scan.Mode, s.scan.RequestID = in.Mode, in.RequestID
	s.scan.TaskID = in.TaskID
	return &s.scan, nil
}

func (s *scanResultTestStore) GetScan(context.Context, int, string, string) (*app.Scan, error) {
	return &s.scan, nil
}

type scanResultTestScanner struct{ app.Scanner }

func (scanResultTestScanner) Capabilities(context.Context, int) (app.Capabilities, error) {
	return app.Capabilities{Fscan: app.Capability{Ready: true}}, nil
}

func TestNetworkScanToolsKeepLargeScopesReadable(t *testing.T) {
	for _, status := range []string{"queued", "running", "cancelling", "succeeded", "partial", "failed", "cancelled"} {
		t.Run(status, func(t *testing.T) {
			// Exercise the real 15-second polling expiry without a wall-clock wait.
			synctest.Test(t, func(t *testing.T) {
				project := app.Project{
					ID:    uuid.NewString(),
					CIDRs: json.RawMessage(`["192.168.10.0/24","192.168.20.0/24","192.168.30.0/24","192.168.48.0/22"]`),
					Ports: json.RawMessage(`[21,22,25,53,80,88,135,139,389,443,445,636,1433,1521,2049,3306,3389,5432,5900,5985,6379,8080,8443,9200,27017]`),
				}
				targets, err := app.ExpandTargets(project, nil)
				if err != nil {
					t.Fatal(err)
				}
				rawTargets, err := json.Marshal(targets)
				if err != nil {
					t.Fatal(err)
				}
				taskID := int64(7)
				now := time.Now().UTC()
				store := &scanResultTestStore{project: project, scan: app.Scan{
					ID: uuid.NewString(), ProjectID: project.ID, TaskID: &taskID,
					RequestID: uuid.NewString(), Mode: "discovery", Status: status,
					Targets: rawTargets, Ports: project.Ports, Options: json.RawMessage(`{}`),
					Phase: "执行阶段", EngineVersion: "fixture", ObservationCount: 982, FindingCount: 2,
					CreatedAt: now, StartedAt: &now,
				}}
				if status == "partial" {
					store.scan.Diagnostic = "开始检查：" + strings.Repeat("异常<>&\n🙂", 2000) + "结束原因：context deadline exceeded"
					store.scan.FinishedAt = &now
				}
				policy := &Policy{app: &app.Facade{Store: store, Scanner: scanResultTestScanner{}}, project: project,
					task: airuntime.TaskExecution{ID: taskID, UserID: 1, RunID: uuid.NewString()}}
				name, input := "network_scan_status", `{"scanId":"`+store.scan.ID+`"}`
				if status == "queued" {
					name, input = "network_scan", `{"mode":"discovery"}`
				}
				var selected tool.CoreTool
				for _, candidate := range policy.TransformTools(t.Context(), "", nil) {
					if candidate.Name() == name {
						selected = candidate
					}
				}
				if selected == nil {
					t.Fatal("scan tool missing")
				}
				before := time.Now()
				got, err := selected.Call(t.Context(), json.RawMessage(input), nil)
				if err != nil || got.IsError {
					t.Fatalf("scan tool failed: %v %s", err, got.Flatten())
				}
				if (status == "running" || status == "cancelling") && time.Since(before) != 15*time.Second {
					t.Fatal("running status no longer uses bounded polling")
				}
				raw := got.Flatten()
				if len(raw) >= 8192 {
					t.Fatalf("scan summary still oversized: %d bytes", len(raw))
				}
				// Model-facing capture must leave a complete JSON object, including
				// status and counters, without creating a persisted-output fallback.
				if captured := tool.Capture(nil, raw); captured != raw || !json.Valid([]byte(captured)) {
					t.Fatal("model received a truncated scan summary")
				}
				var summary struct {
					ID, Status, Phase, Mode, Diagnostic                    string
					TaskID                                                 string `json:"taskId"`
					TargetCount, PortCount, ObservationCount, FindingCount int
					DiagnosticTruncated                                    bool
					StartedAt, FinishedAt                                  *time.Time
				}
				if err := json.Unmarshal([]byte(raw), &summary); err != nil {
					t.Fatal(err)
				}
				if summary.ID != store.scan.ID || summary.Status != status || summary.Phase != store.scan.Phase || summary.Mode != "discovery" || summary.TaskID != "7" || summary.TargetCount != 1792 || summary.PortCount != 25 || summary.ObservationCount != 982 || summary.FindingCount != 2 || summary.StartedAt == nil || !summary.StartedAt.Equal(now) {
					t.Fatalf("missing scan metadata: %+v", summary)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal([]byte(raw), &fields); err != nil {
					t.Fatal(err)
				}
				for _, field := range []string{"targets", "ports", "options", "inputFilename", "inputPayload"} {
					if _, ok := fields[field]; ok {
						t.Fatalf("scan summary contains bulk field %q", field)
					}
				}
				if status == "partial" {
					if !summary.DiagnosticTruncated || !utf8.ValidString(summary.Diagnostic) || !strings.HasPrefix(summary.Diagnostic, "开始检查：") || !strings.HasSuffix(summary.Diagnostic, "结束原因：context deadline exceeded") || summary.FinishedAt == nil || !summary.FinishedAt.Equal(now) {
						t.Fatal("partial scan lost its diagnostic boundaries or finish time")
					}
				} else if summary.DiagnosticTruncated {
					t.Fatal("short diagnostic incorrectly marked truncated")
				}
				// The full storage/API representation must still retain the scope.
				full, err := json.Marshal(store.scan)
				if err != nil || !strings.Contains(string(full), `"targets":`) || len(store.scan.Targets) != len(rawTargets) {
					t.Fatal("summary mutated the stored scan")
				}
				t.Logf("%s/%s: %d-byte full scan -> %d-byte model summary", name, status, len(full), len(raw))
			})
		})
	}
}
