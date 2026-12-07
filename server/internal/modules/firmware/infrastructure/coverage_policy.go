package infrastructure

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/norma/tool"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

const coverageGuidance = `
【组件、候选与恢复待办】
首次分析必须 triage 扫描原件及实际解包目录：递归建立二进制/脚本/配置清单，同时发现 Wi-Fi 帧、HTTP 请求、危险内存写入以及 appSecret、clientSecret、API/access/refresh key/token、password、私钥等候选，不等用户给关键词。解包、转换后的新产物也要扫描。triage 是线索定位，不证明漏洞或凭证有效；应读取偏移上下文、查引用/使用路径、剔除占位符与样例，保留原始值和出处。
优先执行待办中的 request：二进制协议线索会依次生成 search_strings→xrefs→analyze_function/disassemble 待办，危险调用也会生成可直接执行的函数分析请求。获得函数证据后，立即追踪外部输入、长度来源、目标容量、边界分支、整数运算和生命周期，不能只枚举所有页面而一直不读代码。Wi-Fi 区分收包与发送、管理帧与数据帧，HTTP 区分请求解析与客户端响应/日志。裸镜像先读取上下文并确定架构/加载模型，prepare 后继续扫描模型；文件偏移不得直接当虚拟地址。没有匹配字符串不能判定输入面不存在；仍须结合驱动/路由表、调用者和内联拷贝复核。
firmware_coverage 保存组件、候选、危险调用函数、未读枚举页、反编译恢复任务。每轮先查看待办；用实际工具结果处理 query，用 action=review 为组件/候选记录证据、结论、未覆盖范围。可用 ids 一次复核最多 20 个由同组真实代码/上下文证据支持的条目；不同产物必须各有证据。不能把“已列举”“被提到”“有一条字符串”当成完成审计。reviewed 仅表示声明范围已复核，不表示整个文件无风险；risk 还须 report_finding 保存发现，未验证线索用 add_hint。
对二进制主动运行 security_map，结合符号与交叉引用定位外部输入和危险操作，再双向追踪函数、调用者、数据与边界。它不能覆盖无符号、内联、间接调用；需补 search_strings/xrefs/disassemble。凭证、认证/授权、Web、协议帧、OTA 签名/防降级/完整性、密码学和状态机分别审查，不能以一条内存路径替代其他安全域。
遇到反编译超时/大结果/函数未识别，先使用 disassemble(address 或 procedure, length<=65536, offset 分页)，不依赖反编译成功；结合 xrefs 定位局部代码。analyze_function 可设 decompileSeconds=10..600，这只是单次解析器时限，无任务轮数/工具次数预算。recover_function(address,reason) 只在私有分析工程中以有依据的指令地址恢复函数；恢复是模型假设，需要校验，不能伪造原始符号或覆盖已有大函数。失败后切后端、查调用点/反汇编/加载模型，不因一次失败直接结束输入面。
工具的 result 是可读的结构化正文；result.hasMore/nextOffset 属于该分析查询，继续 firmware_analyze 同参数下一页。evidenceHasMore/evidenceNextOffset 只表示原始证据正文分页，用 firmware_evidence，两者不能混淆。函数列表按页展示，REA 的重复 MCP 包装不再挤占正文。
先完成待办、检查矩阵、输入面追踪、漏洞保存，再用 firmware_coverage action=finalize 作遗漏复核：检查所有适用域、候选误报/风险处置、未探索函数与失败路径、重复发现和待实机验证项。任何后续证据或检查变化都会使复核过期，需再次复核后 firmware_report。真实材料不足允许 blocked 并交付明确的部分覆盖报告；不能将可恢复的工具失败、未读分页或未处理线索隐藏在报告末尾后宣称分析全面。
任务不设轮数、工具次数或累计 token 预算；分页变小只表示当前上下文空间变化，应继续读取或压缩，不能声称会话额度已耗尽。待办未完成时不要反复试 finalize/report，也不能为了清零把未分析项标为已复核或 blocked。确需交付当前结果时，firmware_report mode=partial、reason=具体未完成原因 会保存标明阶段结果的六章报告，用简短文字说明关键缺口并保留原待办；阶段报告不证明目标达成，用户继续时从原进度恢复。
对话和漏洞报告只输出结论、必要证据、影响、修复建议与关键验证缺口。组件与候选复核覆盖、逐项待办状态和工具流水留在工作台内部，不向用户重复展开；不能为了简短而隐去实际未验证的溢出风险。`

func coverageView(c app.AuditCoverage, offset, size int) map[string]any {
	pending := c.Pending()
	if offset > len(pending) {
		offset = len(pending)
	}
	end := min(offset+size, len(pending))
	return map[string]any{"version": c.Version, "counts": c.Counts(), "pending": pending[offset:end], "nextOffset": end, "hasMore": end < len(pending), "finalReview": c.Review, "memoryRecheck": c.MemoryRecheck}
}

func (p *Policy) coverageTool() tool.CoreTool {
	props := map[string]any{
		"action":      map[string]any{"type": "string", "enum": []string{"status", "review", "finalize"}},
		"ids":         arrayProp("持久化待办 ID（不是证据 UUID）；一次最多 20 项"),
		"status":      map[string]any{"type": "string", "enum": []string{"reviewed", "risk", "false_positive", "not_applicable", "blocked"}},
		"summary":     prop("检查了什么、结论依据；风险需同步保存 finding，不能仅关闭待办"),
		"limitations": prop("未覆盖路径、假设、误报理由或实际阻塞和下一步条件"),
		"evidenceIds": arrayProp("对应产物的代码/上下文/恢复尝试证据 UUID"),
		"offset":      map[string]any{"type": "integer", "minimum": 0, "description": "status 的待办列表分页；复核后待办列表会缩短，请从 0 重新读取"},
	}
	return p.build("firmware_coverage", "查看并复核组件/候选/危险调用/恢复待办；finalize 完成遗漏复核后才能生成报告", props, []string{"action"}, func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		var in struct {
			app.CoverageUpdate
			Offset int `json:"offset"`
		}
		if json.Unmarshal(raw, &in) != nil || in.Offset < 0 {
			return tool.Errorf("复核参数无效"), nil
		}
		if in.Action != "status" {
			if err := p.app.Store.SaveCoverage(ctx, p.task, in.CoverageUpdate); err != nil {
				return tool.Errorf(err.Error()), nil
			}
			p.advanced(string(raw))
		}
		b, err := p.app.Store.Binding(ctx, p.task)
		if err != nil {
			return tool.Errorf(err.Error()), nil
		}
		return result(coverageView(app.Coverage(b.Run.Analysis), in.Offset, 20))
	})
}

func (p *Policy) reportTool() tool.CoreTool {
	props := map[string]any{
		"mode":   map[string]any{"type": "string", "enum": []string{"final", "partial"}, "description": "默认 final 要求完成检查及遗漏复核；partial 仅交付已有结果，不清除未完成项，不证明目标达成"},
		"reason": prop("partial 必填：具体未完成原因、缺口和后续步骤；不能将未检查写为安全"),
	}
	return p.build("firmware_report", "生成并保存六章测试报告；可明确选择阶段交付，未完成工作保留可续跑", props, nil, func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		var in struct{ Mode, Reason string }
		if json.Unmarshal(raw, &in) != nil || (in.Mode != "" && in.Mode != "final" && in.Mode != "partial") {
			return tool.Errorf("mode 必须为 final 或 partial"), nil
		}
		var r app.Report
		var err error
		if in.Mode == "partial" {
			r, err = p.app.PartialReport(ctx, p.task, in.Reason)
		} else {
			r, err = p.app.Report(ctx, p.task)
		}
		if err != nil {
			return tool.Errorf(err.Error()), nil
		}
		b, err := p.app.Store.Binding(ctx, p.task)
		if err != nil {
			return tool.Errorf(err.Error()), nil
		}
		c := app.Coverage(b.Run.Analysis)
		return result(map[string]any{"saved": true, "partial": c.Review != nil && c.Review.Mode == "partial", "pending": len(c.Pending()), "filename": r.Filename, "projectId": b.Project.ID, "runId": b.Run.ID})
	})
}

// Refreshed every model turn, including after context compression. The model
// need not remember which candidates or failed queries it left unresolved.
func (p *Policy) ChatTurn(ctx context.Context) (airuntime.WorkbenchChatTurn, error) {
	p.mu.Lock()
	admitted, audit := p.admitted, p.audit
	p.mu.Unlock()
	if !admitted {
		return airuntime.WorkbenchChatTurn{Instruction: "先 firmware_workflow 确认用户要求分析/继续(start)或只回答(answer/status)。", Tools: []string{"firmware_workflow"}}, nil
	}
	if !audit {
		return airuntime.WorkbenchChatTurn{}, nil
	}
	b, err := p.app.Store.Binding(ctx, p.task)
	if err != nil {
		return airuntime.WorkbenchChatTurn{}, err
	}
	c := app.Coverage(b.Run.Analysis)
	view := coverageView(c, 0, 5)
	view["pendingMemory"] = app.PendingMemorySurfaces(b.Run.Analysis)
	raw, _ := json.Marshal(view)
	return airuntime.WorkbenchChatTurn{Instruction: fmt.Sprintf("内部分析待办（无需向用户逐项转述）：%s。按 request 推进代码追踪及失败恢复；优先核实 Wi-Fi 帧、HTTP 请求的输入长度与写入边界，真实代码结论存 firmware_memory_review，不用字符串命中作漏洞结论。当前 revision=%d；完成检查/发现和遗漏复核后生成报告，对用户简述漏洞与关键待验证项。", raw, b.Run.Revision)}, nil
}

func analyzeResult(e app.Evidence) (tool.Result, error) {
	out := map[string]any{"evidenceId": e.ID, "status": e.Status, "sha256": e.SHA256}
	if len(e.Payload) <= 64<<10 {
		out["data"] = json.RawMessage(e.Payload)
		out["evidenceHasMore"] = false
	} else {
		raw := []rune(string(e.Payload))
		end := min(len(raw), 12000)
		out["preview"] = string(raw[:end])
		out["evidenceHasMore"] = end < len(raw)
		out["evidenceNextOffset"] = end
		out["nextStep"] = "使用 firmware_evidence 分页读取正文；不能从截断摘要宣称已检查整个程序"
	}
	return result(out)
}
