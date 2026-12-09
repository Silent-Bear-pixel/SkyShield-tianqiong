package application

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
)

type Analysis struct {
	DeviceType          string   `json:"deviceType"`
	Architecture        string   `json:"architecture"`
	Form                string   `json:"form"`
	BuildDate           string   `json:"buildDate"`
	MainProgram         string   `json:"mainProgram"`
	NetworkCapabilities []string `json:"networkCapabilities"`
	WebFeatures         string   `json:"webFeatures"`
	SystemStructure     string   `json:"systemStructure"`
	ExploitChains       string   `json:"exploitChains"`
	Limitations         string   `json:"limitations"`
	EvidenceIDs         []string `json:"evidenceIds"`
}
type Report struct {
	Filename string `json:"filename"`
	Markdown string `json:"markdown"`
}

func unknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "未知（静态证据不足）"
	}
	return s
}
func cell(s string) string { return strings.NewReplacer("|", "\\|", "\n", " ", "\r", " ").Replace(s) }
func ReportName(name string, t time.Time) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune("/\\:*?\"<>|", r) {
			return '_'
		}
		return r
	}, name)
	r := []rune(name)
	if len(r) > 120 {
		name = string(r[:120])
	}
	return t.UTC().Format("20060102T150405Z") + "-" + name + "-安全测试报告.md"
}
func RenderReport(b Binding, checks []CheckResult, findings []Finding, evidence []Evidence) Report {
	var a Analysis
	_ = json.Unmarshal(b.Run.Analysis, &a)
	name := ReportName(b.Image.DisplayName, b.Run.CreatedAt)
	var out strings.Builder
	fmt.Fprintf(&out, "# %s · 安全测试报告\n\n", cell(b.Image.DisplayName))
	fmt.Fprintf(&out, "> **分析方式：** 固件静态分析　｜　**基线版本：** %s。\n> 未执行目标程序或复现 PoC；静态推断与进一步验证要求分别列明。\n\n", cell(b.Run.BaselineVersion))
	out.WriteString("## 1. 固件基本信息\n\n| 项目 | 内容 |\n| :--- | :--- |\n")
	for _, v := range [][2]string{{"固件名称", b.Image.DisplayName}, {"固件大小", fmt.Sprintf("%d 字节", b.Image.Size)}, {"SHA256", reportCode(b.Image.SHA256)}, {"推测设备类型", unknown(a.DeviceType)}, {"CPU 架构", unknown(a.Architecture)}, {"固件形态", unknown(a.Form)}, {"编译日期", unknown(a.BuildDate)}, {"主程序标识", unknown(a.MainProgram)}, {"网络能力", unknown(strings.Join(a.NetworkCapabilities, " / "))}, {"Web 管理特征", unknown(a.WebFeatures)}} {
		fmt.Fprintf(&out, "| **%s** | %s |\n", v[0], cell(v[1]))
	}
	fmt.Fprintf(&out, "\n**画像证据：** %s\n\n> 编译日期等推测项以证据出处为准，文件时间不等于确定的编译日期。\n\n## 2. 系统结构\n\n%s\n\n## 3. 风险概览\n\n", reportReferences(a.EvidenceIDs), unknown(a.SystemStructure))
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	fmt.Fprintf(&out, "本次共登记 **%d** 项漏洞或风险，结论以第四章的证据与验证状态为准。\n\n### 3.1 风险等级分布\n\n| 风险等级 | 数量 |\n| :--- | ---: |\n", len(findings))
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		fmt.Fprintf(&out, "| %s | %d |\n", reportSeverity(s), counts[s])
	}
	out.WriteString("\n### 3.2 合规检查概览\n\n> 合规结论仅适用于已获取的静态证据，不构成 EN 18031 或 CRA 产品符合性认证。\n\n| 编号 | 检查项 | 类别 | 结论 |\n| :--- | :--- | :--- | :--- |\n")
	results := map[string]CheckResult{}
	for _, check := range checks {
		results[check.CheckID] = check
	}
	labels := map[string]string{"pass": "通过（静态范围）", "fail": "不通过", "unknown": "无法判定", "not_applicable": "不适用", "": "未检查"}
	for _, check := range Baseline {
		r := results[check.ID]
		fmt.Fprintf(&out, "| %s | %s | %s | %s |\n", check.ID, cell(check.Title), cell(check.Category), labels[r.Status])
	}
	out.WriteString("\n## 4. 漏洞/风险详情\n\n")
	if len(findings) == 0 {
		out.WriteString("本次未登记有充分证据的漏洞。未发现不等于不存在风险，请结合检查矩阵和未覆盖范围判断。\n\n")
	}
	for i, f := range findings {
		fmt.Fprintf(&out, "### 4.%d %s\n\n| 属性 | 内容 |\n| :--- | :--- |\n| 风险等级 | **%s** |\n| 可信度 | %s |\n| 验证状态 | %s |\n\n", i+1, cell(f.Name), reportSeverity(f.Severity), reportConfidence(f.Confidence), cell(reportVerification(f.Verification)))
		fmt.Fprintf(&out, "#### 漏洞描述\n\n%s\n\n#### 漏洞产生原因\n\n%s\n\n#### 证据\n\n- **证据位置：** %s\n- **证据编号：** %s\n\n", unknown(f.Description), unknown(f.Cause), reportCode(f.Location), reportReferences(f.EvidenceIDs))
		fmt.Fprintf(&out, "#### 影响\n\n%s\n\n#### 漏洞复现\n\n> 以下为静态推演的复现材料，**未执行**。\n\n%s\n\n#### 修复建议\n\n%s\n\n#### 进一步验证要求\n\n%s\n\n", unknown(f.Impact), reportPoC(f.PoC), unknown(f.Recommendation), unknown(f.RuntimeNotes))
		writeFindingReport(&out, f.TaskReport)
		if i+1 < len(findings) {
			out.WriteString("---\n\n")
		}
	}
	out.WriteString("## 5. 利用链\n\n> 以下仅为静态路径推断，不能视为已成功利用。\n\n")
	out.WriteString(unknown(a.ExploitChains) + "\n\n")
	for _, f := range findings {
		if strings.TrimSpace(f.ExploitChain) != "" {
			fmt.Fprintf(&out, "### %s\n\n%s\n\n", cell(f.Name), f.ExploitChain)
		}
	}
	out.WriteString("## 6. 其他情况说明\n\n### 6.1 分析局限与待验证事项\n\n")
	out.WriteString(unknown(a.Limitations) + "\n\n")
	writeAuditLimitations(&out, b.Run.Analysis)
	out.WriteString("- 物理接口状态、硬件熔丝、真实网络可达性与无线协商需要后续验证。\n- 运行时内存布局、真实权限边界及利用成功率需要在适用环境中进一步确认。\n- CRA 产品生命周期、支持期与漏洞处理流程需要组织与产品资料。\n\n")
	return Report{Filename: name, Markdown: out.String()}
}

func reportSeverity(value string) string {
	if label := map[string]string{"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示"}[value]; label != "" {
		return label
	}
	return unknown(value)
}

func reportConfidence(value string) string {
	if label := map[string]string{"high": "高", "medium": "中", "low": "低"}[value]; label != "" {
		return label
	}
	return unknown(value)
}

func reportVerification(value string) string {
	switch value {
	case "static_only":
		return "静态分析结论（未执行）"
	case "runtime_required":
		return "需进一步验证（未执行）"
	default:
		return unknown(value)
	}
}

func reportCode(value string) string {
	if strings.TrimSpace(value) == "" {
		return "未记录"
	}
	fence := "`"
	for strings.Contains(value, fence) {
		fence += "`"
	}
	return fence + " " + strings.NewReplacer("\n", " ", "\r", " ").Replace(value) + " " + fence
}

func reportReferences(ids []string) string {
	if len(ids) == 0 {
		return "未关联证据"
	}
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = reportCode(id)
	}
	return strings.Join(values, "、")
}

func reportPoC(value string) string {
	if strings.TrimSpace(value) == "" {
		return "未提供复现材料，需结合证据进一步补充。"
	}
	// Preserve existing Markdown steps/fences. Wrap bare requests or scripts so
	// their indentation, angle brackets and credentials remain literal text.
	open, width, found := byte(0), 0, false
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 3 || line[0] != '`' && line[0] != '~' {
			continue
		}
		n := 0
		for n < len(line) && line[n] == line[0] {
			n++
		}
		if n < 3 {
			continue
		}
		if open == 0 {
			open, width, found = line[0], n, true
		} else if line[0] == open && n >= width && strings.TrimSpace(line[n:]) == "" {
			open = 0
		}
	}
	if found && open == 0 {
		return value
	}
	language := "text"
	trimmed := strings.TrimSpace(value)
	for _, method := range []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS "} {
		if strings.HasPrefix(trimmed, method) && strings.Contains(strings.SplitN(trimmed, "\n", 2)[0], "HTTP/") {
			language = "http"
		}
	}
	if strings.HasPrefix(trimmed, "curl ") || strings.HasPrefix(trimmed, "#!/bin/") || strings.HasPrefix(trimmed, "python3 ") {
		language = "bash"
	}
	if strings.HasPrefix(trimmed, "import ") || strings.HasPrefix(trimmed, "from ") || strings.HasPrefix(trimmed, "#!/usr/bin/env python") {
		language = "python"
	}
	fence := "```"
	for strings.Contains(value, fence) {
		fence += "`"
	}
	return fence + language + "\n" + value + "\n" + fence
}
