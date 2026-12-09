package main

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	airepo "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

func verifyFirmwareFindingReportExport(t *testing.T, f *app.Facade, tasks *airepo.TaskStore, execution airuntime.TaskExecution, other int, project, run string, findingID int64) {
	t.Helper()
	ctx := context.Background()
	before, err := f.Store.GetRun(ctx, execution.UserID, project, run)
	if err != nil {
		t.Fatal(err)
	}
	readDetail := func() aiapp.TaskFinding {
		t.Helper()
		page, err := tasks.ListTaskFindings(ctx, execution.UserID, execution.ID, aiapp.TaskFindingFilter{ID: findingID, Size: 1}, true)
		if err != nil || len(page.Items) != 1 || page.Items[0].NodeID == nil {
			t.Fatal("task finding detail unavailable", err)
		}
		return page.Items[0]
	}
	detail := readDetail()
	for _, markdown := range []string{
		"## 完整漏洞报告\n\n首次分析的完整调用路径。\n\n```c\ncopy(dst, src, length);\n```",
		"## 更新后的完整漏洞报告\n\n重新核对的输入来源、长度约束与修复步骤。\n\n| 参数 | 条件 |\n| --- | --- |\n| length | capacity |",
	} {
		if _, err = tasks.UpdateFindingReport(ctx, execution.UserID, execution.RunID, uuid.NewString(), *detail.NodeID, markdown, &detail.EvidenceVersion); err != nil {
			t.Fatal(err)
		}
		detail = readDetail()
		if detail.Report != markdown {
			t.Fatal("task detail did not retain the saved report")
		}
		findings, err := f.Store.Findings(ctx, execution.UserID, project, run)
		if err != nil || len(findings) != 1 || findings[0].TaskReport == nil {
			t.Fatal("firmware findings did not load the linked task report", err)
		}
		linked := findings[0].TaskReport
		if linked.Markdown != detail.Report || linked.EvidenceVersion != detail.EvidenceVersion || linked.ReportEvidenceVersion != detail.ReportEvidenceVersion {
			t.Fatal("firmware and AI detail use different report content or evidence versions")
		}
		report, revision, err := f.ExportReport(ctx, execution.UserID, project, run, false)
		if err != nil || revision != before.Revision || strings.Count(report.Markdown, detail.Report) != 1 || !strings.Contains(report.Markdown, findings[0].Description) {
			t.Fatal("historical export lost task detail or original evidence", err)
		}
		verifyFirmwareReportHTTP(t, f, execution.UserID, other, project, run, true)
	}
	after, err := f.Store.GetRun(ctx, execution.UserID, project, run)
	if err != nil || after.Revision != before.Revision || after.Report != before.Report {
		t.Fatal("report export or task report update rewrote the saved firmware audit", err)
	}
	if _, _, err = f.ExportReport(ctx, other, project, run, true); err == nil {
		t.Fatal("another owner read the task report through firmware export")
	}
}
