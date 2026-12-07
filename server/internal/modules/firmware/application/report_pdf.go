package application

import (
	"context"
	"fmt"
)

func (f *Facade) ReportPDF(ctx context.Context, report Report) ([]byte, error) {
	if f.PDF == nil {
		return nil, fmt.Errorf("%w：PDF 导出环境未配置，仍可下载 Markdown 报告", ErrUnavailable)
	}
	return f.PDF.Render(ctx, report)
}
