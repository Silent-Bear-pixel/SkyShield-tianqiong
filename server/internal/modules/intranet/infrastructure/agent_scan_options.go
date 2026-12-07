package infrastructure

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/tool"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func scanOptionsSchema() map[string]any {
	return map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
		"inventoryTool": map[string]any{"type": "string", "enum": []string{"impacket", "netexec"}, "description": "SMB 盘点：impacket 仅读取协商信息；netexec 额外访问 RPC/AD 端口并尝试匿名和 Guest 登录"},
		"inventoryPort": map[string]any{"type": "integer", "minimum": 1, "maximum": 65535, "description": "仅 netexec 必填，SMB 服务 TCP 端口"},
		"services":      map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": app.AssessmentServices}, "description": "只检查选定服务；省略时由检查类型选择模块"},
		"bruteForce":    map[string]any{"type": "boolean", "description": "使用所选服务内置口令字典进行暴力破解/弱口令验证"},
		"webPoc":        map[string]any{"type": "boolean", "description": "启用内置 Web PoC，默认根据服务指纹选择"},
		"pocFilter":     property("用 network_pocs 查询的内置 PoC 名称关键词，多个以逗号分隔；需 webPoc=true"),
		"redisExploit":  map[string]any{"type": "object", "additionalProperties": false, "required": []string{"writePath", "writeContent"}, "properties": map[string]any{"writePath": property("Redis 服务端待写入文件的规范绝对路径，使用独立验证文件"), "writeContent": property("写入内容，1–4096 字节；会改变目标数据并写入文件")}},
		"reason":        property("调用上述主动验证能力时必填，说明与用户目标、已有服务证据的关系"),
	}}
}

func (s *Scanner) POCNames() ([]string, error) {
	raw, e := os.ReadFile(filepath.Join(s.Root, "fscan.json"))
	if e != nil {
		return nil, e
	}
	var manifest struct{ POCs []string }
	if json.Unmarshal(raw, &manifest) != nil || len(manifest.POCs) == 0 {
		return nil, fmt.Errorf("未安装 Web PoC 目录，请更新内网工具")
	}
	return manifest.POCs, nil
}

func (p *Policy) pocTool() tool.CoreTool {
	return p.build("network_pocs", "查询已安装的 Web PoC 名称，供 network_scan 的 pocFilter 使用", map[string]any{"query": property("名称关键词，可为空"), "page": map[string]any{"type": "integer", "minimum": 1}}, nil, true, func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		var in struct {
			Query string
			Page  int
		}
		if json.Unmarshal(raw, &in) != nil || len(in.Query) > 256 || in.Page < 0 || in.Page > 10000 {
			return tool.Errorf("查询参数无效"), nil
		}
		source, ok := p.app.Scanner.(interface{ POCNames() ([]string, error) })
		if !ok {
			return tool.Errorf("扫描器不支持 Web PoC 目录查询"), nil
		}
		names, e := source.POCNames()
		if e != nil {
			return tool.Errorf(e.Error()), nil
		}
		filtered := []string{}
		for _, name := range names {
			if strings.Contains(strings.ToLower(name), strings.ToLower(in.Query)) {
				filtered = append(filtered, name)
			}
		}
		if in.Page == 0 {
			in.Page = 1
		}
		start := min((in.Page-1)*50, len(filtered))
		end := min(start+50, len(filtered))
		return result(map[string]any{"names": filtered[start:end], "totalSize": len(filtered), "page": in.Page, "hasMore": end < len(filtered)})
	})
}
