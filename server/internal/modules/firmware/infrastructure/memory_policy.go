package infrastructure

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/Autumn-27/norma/tool"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

const memoryGuidance = `
【首次分析必须主动执行的内存安全专项】
识别镜像后优先建立输入面清单，不能等用户追问缓冲区溢出才开始。firmware_workflow 返回 memorySurfaces / pendingMemory；先查明各输入面的适用性，然后自主选择 REA/Ghidra/文件读取等静态工具。
以入口正向追踪 + 从危险写入反向追踪相互校验：接收/中断/回调/路由→分发→解析→长度字段与符号/整数截断/加减乘→栈或堆容量→复制、循环写入、格式化输出→校验是否支配所有写入。memcpy/strcpy 只是线索，必须检查内联拷贝、循环、函数指针和间接分发。容量未知时检查栈帧、调用者分配及反汇编，不凭反编译变量类型猜测。
发现 Wi-Fi 能力时主动追踪空中帧分发与管理帧各子类（认证、关联/重关联、探测、Action）、IE/TLV、数据帧/重组；串口 AT、连接事件或 HTTP 客户端分析不能替代无线帧解析。BLE/其他无线、HTTP 服务/客户端、OTA/文件解析同理，按实际能力展开，未覆盖子类逐一记录。无符号时结合字符串引用、调用者、分发表与地址恢复路径；不要仅凭搜索无结果写不存在。
用 firmware_memory_review 按输入面持久化覆盖和路径，每条 trace 关联真实代码证据。analyzed 仅指所列路径已分析，不等于整个输入面安全；bounded 仅指有完整边界证据的该路径。unknown/blocked 不是省略分析的捷径：必须先尝试静态恢复并引用工具结果、写明下一步条件；工具失败不能证明 not_applicable。风险写 report_finding，并同步 BIN-02/NET-03/WEB-06 等相关检查。
探索图按起点→目标→意图→事实→漏洞/提示→结束展示，保留真实的一对多、多对多证据关系，不能为了展示强造单链。workflow start 会登记原任务目标（保持未达成）；先 graph_overview / list_goals 查看意图和目标。按输入面/分析目的 add_intent，parent_ids 可引用 fact/finding 或待验证 hint；顶层方向省略会自动连接起点。record_fact 必须带实际 intent_id，返回整数事实节点 ID。report_finding 同时传 fact_ids（支撑事实）、intent_id（执行归属）、evidenceIds（工具证据 UUID）；三者不能混用。由事实提出待验证线索时 add_hint 同样传 fact_ids，后续 add_intent 用该 hint 作 parent_ids 回流验证。
报告保存后，结合目标文字逐一复核，仅当真实事实/漏洞足以证明目标达成才调用 prove_goal(goal_id,evidence_id,reason)。提示、计划、字符串命中或已生成报告不自动证明任意安全目标；有未完成条件的目标保持 open 并说明。未发现漏洞但有充分范围和边界证据时，可由事实直接证明相应目标。禁止为了凑齐主链制造事实、漏洞或达成状态。
报告前逐项检查 pendingMemory，全部输入面已有分析、真实阻塞或有依据的不适用结论后才可完成。专项路径留在工作台内部；对话和报告简述实际风险、证据与关键验证缺口，不展开专项覆盖清单。任何受阻或未知路径不能汇总为相关检查通过。保持纯静态，不执行帧发送、PoC、目标程序或仿真。`

func (p *Policy) memoryReviewTool() tool.CoreTool {
	traceProps := map[string]any{"evidenceIds": arrayProp("本条路径的代码证据 UUID"), "verdict": map[string]any{"type": "string", "enum": []string{"risk", "bounded", "unknown"}}}
	for key, desc := range map[string]string{
		"source":     "输入来源、入口函数/地址/文件行号及可控条件",
		"length":     "长度字段和传播路径，包括解码/解压后的实际长度",
		"capacity":   "目标栈/堆/全局缓冲区容量及证据；未知说明原因",
		"sink":       "复制/循环写入/格式化等操作的函数与地址/行号",
		"bounds":     "边界条件、校验与写入的顺序、调用者约束及绕过分支",
		"arithmetic": "整数位宽、符号、截断、溢出及长度运算",
		"lifetime":   "分配/释放/复用、UAF/double-free 或不涉及的依据",
	} {
		traceProps[key] = prop(desc)
	}
	props := map[string]any{
		"surfaceId":   map[string]any{"type": "string", "enum": []string{"wifi", "ble", "radio", "network", "web", "ota", "local", "binary"}},
		"status":      map[string]any{"type": "string", "enum": []string{"analyzed", "blocked", "not_applicable"}},
		"coverage":    prop("已检查的入口、帧子类、函数和范围；不得将单一路径泛化为全部"),
		"reason":      prop("结论依据/适用性；失败或缺材料不能写不适用"),
		"attempts":    prop("实际进行的静态查询、转换、交叉引用与代码审查"),
		"limitations": prop("未检查子类、未知容量/间接调用、后续取证条件；无已知缺口也需说明范围"),
		"evidenceIds": arrayProp("本输入面实际工具证据 UUID"),
		"traces":      map[string]any{"type": "array", "items": map[string]any{"type": "object", "additionalProperties": false, "properties": traceProps, "required": []string{"source", "length", "capacity", "sink", "bounds", "arithmetic", "lifetime", "verdict", "evidenceIds"}}},
	}
	return p.build("firmware_memory_review", "保存输入面的内存安全专项和输入到写入的证据路径；报告前必须完成各输入面，禁止仅凭字符串标记已分析", props, []string{"surfaceId", "status", "coverage", "reason", "attempts", "limitations", "evidenceIds", "traces"}, func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
		var review app.MemoryReview
		if json.Unmarshal(raw, &review) != nil {
			return tool.Errorf("专项参数无效"), nil
		}
		if err := p.app.Store.SaveMemoryReview(ctx, p.task, review); err != nil {
			return tool.Errorf(err.Error()), nil
		}
		p.advanced(string(raw))
		b, err := p.app.Store.Binding(ctx, p.task)
		if err != nil {
			return tool.Errorf(err.Error()), nil
		}
		return result(map[string]any{"saved": true, "pendingMemory": app.PendingMemorySurfaces(b.Run.Analysis)})
	})
}

// Main-chat executions have no worker IntentID. Require explicit provenance
// there instead of silently storing facts/findings without their yielding edge.
type firmwareFactTool struct{ tool.CoreTool }

func (t *firmwareFactTool) Call(ctx context.Context, raw json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	var in struct {
		IntentID json.RawMessage `json:"intent_id"`
		Facts    []struct {
			IntentID json.RawMessage `json:"intent_id"`
		} `json:"facts"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return tool.Errorf("事实参数无效"), nil
	}
	valid := func(id json.RawMessage) bool {
		var n int64
		if json.Unmarshal(id, &n) == nil {
			return n > 0
		}
		var s string
		if json.Unmarshal(id, &s) == nil {
			var err error
			n, err = strconv.ParseInt(s, 10, 64)
			return err == nil && n > 0
		}
		return false
	}
	if len(in.Facts) == 0 && !valid(in.IntentID) {
		return tool.Errorf("请先用 graph_overview / add_intent 确定实际分析意图，并传 intent_id 连接事实"), nil
	}
	for _, fact := range in.Facts {
		if !valid(fact.IntentID) && !valid(in.IntentID) {
			return tool.Errorf("每条事实需有实际 intent_id，批量可使用顶层 intent_id"), nil
		}
	}
	return t.CoreTool.Call(ctx, raw, tc)
}
