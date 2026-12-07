package infrastructure

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/tool"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

// Bundled from the user-supplied CodeAudit directory. Paths and contents are
// hashed together; a running revision never silently switches methodology.
//
//go:embed skills
var skillFiles embed.FS

func SkillDigest() string {
	h := sha256.New()
	_ = fs.WalkDir(skillFiles, "skills", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		raw, e := skillFiles.ReadFile(path)
		if e != nil {
			return e
		}
		fmt.Fprintf(h, "%s\x00%d\x00", path, len(raw))
		h.Write(raw)
		return nil
	})
	return fmt.Sprintf("%x", h.Sum(nil))
}
func skillTool() tool.CoreTool {
	return sourceTool("audit_skill", "读取内置代码审计方法库。path 为空列出资源；先读 code-security-audit/SKILL.md 和 code-security-audit/references/00-methodology.md。只读，不执行脚本。", map[string]any{"path": stringProperty("相对于内置方法库的 Markdown 路径")}, []string{}, true, func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		var in struct{ Path string }
		if json.Unmarshal(raw, &in) != nil {
			return tool.Errorf("资源路径无效"), nil
		}
		if in.Path == "" {
			paths := []string{}
			_ = fs.WalkDir(skillFiles, "skills", func(path string, entry fs.DirEntry, err error) error {
				if err == nil && !entry.IsDir() {
					paths = append(paths, strings.TrimPrefix(path, "skills/"))
				}
				return err
			})
			return jsonResult(map[string]any{"paths": paths, "sha256": SkillDigest()})
		}
		if !fs.ValidPath(in.Path) || !strings.HasSuffix(in.Path, ".md") {
			return tool.Errorf("资源路径无效"), nil
		}
		content, err := skillFiles.ReadFile("skills/" + in.Path)
		if err != nil {
			return tool.Errorf("方法库资源不存在"), nil
		}
		return tool.Text("【平台报告约定，优先于以下原始方法库示例】\n" + app.AuditPoCInstructions + agent.CredentialEvidenceInstructions + "\n\n---\n" + string(content)), nil
	})
}
