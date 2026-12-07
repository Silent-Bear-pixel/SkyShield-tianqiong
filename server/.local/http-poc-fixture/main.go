package main

import (
	"encoding/json"
	"os"
	"time"

	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

func main() {
	e, _ := json.Marshal(app.CodeEvidence{Kind: app.CodeAudit, Path: "Controller.java", StartLine: 10, EndLine: 11, Snippet: "read(request)", Track: "AUTHZ", EntryPoint: "POST /api/records", Trace: "request to record", Recommendation: "校验记录归属", Verification: "source_only", FindingReportFields: app.FindingReportFields{PoC: "```bash\ncurl -X POST 'https://example.invalid/api/records' -H 'Content-Type: application/json' -H 'Authorization: Bearer <TOKEN>' --data-raw '{\"id\":\"<RECORD_ID>\"}'\n```"}})
	r := app.RenderAuditReport(app.Project{DisplayName: "HTTP raw 格式验收样例"}, app.Run{CreatedAt: time.Now()}, app.Revision{ID: "synthetic"}, []app.Finding{{ID: 1, DisplayName: "合成报告示例", VulnClass: "AUTHZ", Severity: "medium", Evidence: e}})
	_ = json.NewEncoder(os.Stdout).Encode(r)
}
