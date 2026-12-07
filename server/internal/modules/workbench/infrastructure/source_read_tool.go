package infrastructure

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/norma/tool"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

func (p *StaticPolicy) readTool() tool.CoreTool {
	props := map[string]any{
		"path":      stringProperty("source_tree 中的相对文件路径"),
		"startLine": map[string]any{"type": "integer", "minimum": 1, "description": "本次起始行；续读使用上次返回的 nextStartLine"},
		"endLine":   map[string]any{"type": "integer", "minimum": 1, "description": "希望读取的最后一行（含）；大范围会自动分段，续读时保持此值"},
	}
	return sourceTool("source_read", "只读源码，行号从 1 开始。自动返回请求范围内最多 200 行和 64 KiB 的完整行；范围过大不报错。返回实际 startLine/endLine、totalLines、hasMore、nextStartLine 和 eof。hasMore=true 时以 nextStartLine 续读到原 endLine。", props, []string{"path", "startLine", "endLine"}, true, func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		var in struct {
			Path               string
			StartLine, EndLine int
		}
		if json.Unmarshal(raw, &in) != nil || !app.ValidSourcePath(in.Path) {
			return tool.Errorf("文件参数无效"), nil
		}
		if in.StartLine < 1 || in.EndLine < in.StartLine {
			return tool.Errorf("startLine 必须从 1 开始，endLine 不得小于 startLine"), nil
		}
		file, err := p.store.SourceFile(ctx, p.task, in.Path)
		if err != nil {
			return tool.Errorf("源码文件不可用"), nil
		}
		page, err := app.ReadSourcePage(file, in.StartLine, in.EndLine)
		if err != nil {
			return tool.Errorf(err.Error()), nil
		}
		if err := p.store.RecordSourceRead(ctx, p.task, in.Path, page.StartLine, page.EndLine); err != nil {
			return tool.Errorf("源码读取记录保存失败，请重试 source_read"), nil
		}
		return jsonResult(page)
	})
}
