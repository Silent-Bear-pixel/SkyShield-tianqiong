package application

import (
	"context"
	"fmt"
	"strings"
)

// ExportReport renders a revision-checked snapshot with the current template.
// Persisted report presence still controls final/draft delivery. Historical
// reports gain presentation fixes without rewriting audit data or conclusions.
func (f *Facade) ExportReport(ctx context.Context, user int, project, run string, draft bool) (Report, int64, error) {
	v, err := f.Store.GetRun(ctx, user, project, run)
	if err != nil {
		return Report{}, 0, err
	}
	if v.Report == "" && !draft {
		return Report{}, 0, fmt.Errorf("%w，报告尚未生成或证据已更新，请由固件 Agent 完成检查后重新生成", ErrConflict)
	}
	checks, err := f.Store.Checks(ctx, user, project, run)
	if err != nil {
		return Report{}, 0, err
	}
	findings, err := f.Store.Findings(ctx, user, project, run)
	if err != nil {
		return Report{}, 0, err
	}
	evidence, _, err := f.Store.EvidenceList(ctx, user, project, run, 1, 1000000)
	if err != nil {
		return Report{}, 0, err
	}
	images, _, err := f.Store.Images(ctx, user, project, 1, 1000000)
	if err != nil {
		return Report{}, 0, err
	}
	for _, image := range images {
		if image.ID != v.ImageID {
			continue
		}
		current, err := f.Store.GetRun(ctx, user, project, run)
		if err != nil {
			return Report{}, 0, err
		}
		if current.Revision != v.Revision {
			return Report{}, 0, fmt.Errorf("%w，分析结果正在更新，请稍后重新导出草稿", ErrConflict)
		}
		report := RenderReport(Binding{Image: image, Run: *v}, checks, findings, evidence)
		if v.Report == "" {
			report.Filename = strings.TrimSuffix(report.Filename, ".md") + "-草稿.md"
			report.Markdown = "> **未完成审计的当前结果草稿**：可能存在未检查、受阻或过期结论，不代表完整分析；请以检查矩阵与覆盖缺口为准。\n\n" + report.Markdown
		}
		return report, v.Revision, nil
	}
	return Report{}, 0, ErrNotFound
}
