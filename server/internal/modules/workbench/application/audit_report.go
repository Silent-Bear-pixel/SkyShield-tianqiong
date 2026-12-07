package application

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

type AuditReport struct {
	Filename string `json:"filename"`
	Markdown string `json:"markdown"`
}

func (f *Facade) Report(ctx context.Context, user int, project, run string) (AuditReport, error) {
	if user <= 0 || !ValidID(project) || !ValidID(run) {
		return AuditReport{}, ErrInvalid
	}
	p, err := f.Store.GetProject(ctx, user, project, false)
	if err != nil {
		return AuditReport{}, err
	}
	r, err := f.Store.GetRun(ctx, user, project, run)
	if err != nil {
		return AuditReport{}, err
	}
	var findings []Finding
	for page := 1; ; page++ {
		rows, total, e := f.Store.ListFindings(ctx, user, project, run, page, 100)
		if e != nil {
			return AuditReport{}, e
		}
		findings = append(findings, rows...)
		if len(findings) >= int(total) {
			break
		}
		if len(rows) == 0 || len(findings) > 10000 {
			return AuditReport{}, invalidEvidence("report", "发现过多，请缩小审计范围")
		}
	}
	revision, err := f.Store.GetRevision(ctx, user, project, r.RevisionID)
	if err != nil {
		return AuditReport{}, err
	}
	return RenderAuditReport(*p, *r, *revision, findings), nil
}

func reportText(value, missing string) string {
	if strings.TrimSpace(value) == "" {
		return missing
	}
	return value
}
func tableText(value string) string {
	return strings.NewReplacer("|", "\\|", "\r", "", "\n", "<br>").Replace(value)
}

// Uses the supplied CodeAudit report/snippet structure. Runtime claims are
// generated from the execution profile, never inferred from an LLM's prose.
func RenderAuditReport(p Project, r Run, v Revision, findings []Finding) AuditReport {
	weights := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	labels := map[string]string{"critical": "严重 (Critical)", "high": "高危 (High)", "medium": "中危 (Medium)", "low": "低危 (Low)", "info": "信息 (Info)"}
	findings = append([]Finding(nil), findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		if weights[findings[i].Severity] != weights[findings[j].Severity] {
			return weights[findings[i].Severity] < weights[findings[j].Severity]
		}
		return findings[i].ID < findings[j].ID
	})
	var out strings.Builder
	write := func(format string, args ...any) { fmt.Fprintf(&out, format, args...) }
	write("# %s 安全测试报告\n\n| 项 | 内容 |\n|---|---|\n| 报告标题 | %s 代码审计报告 |\n| 测试对象 | 源码版本 %s |\n| 所属组织 | %s |\n| 源码 SHA-256 | %s |\n| 测试类型 | 白盒静态源码审计 |\n| 测试日期 | %s |\n| 报告版本 | v1.0 |\n| 运行状态 | %s |\n\n", p.DisplayName, tableText(p.DisplayName), v.ID, tableText(p.OrganizationName), v.SHA256, r.CreatedAt.Format("2006-01-02"), r.Status)
	write("## 0. 授权声明\n本报告范围限定为项目上传的固定源码版本。本次仅进行源码审计，未对运行环境发起网络请求或运行 PoC。运行环境授权与范围未在本平台执行。\n\n### 0.1 测试账号与凭据处理\n为便于人工验证，证据与复现方案可保留源码或用户提供材料中的凭证原文及来源，不强制脱敏。未取得的凭证标明缺口；本次未验证凭证有效性或执行登录。\n\n")
	if len(r.Checkpoints) > 0 {
		status := "审计阶段尚未完成，以下为已保存的阶段结果。"
		if len(PendingAuditPhases(r.Checkpoints)) == 0 {
			status = "审计流程已完成；实际覆盖范围和限制见阶段记录。"
			for _, item := range r.Checkpoints {
				if item.Status == "blocked" {
					status = "已输出报告，但存在受阻阶段，审计范围仅部分完成。"
					break
				}
			}
		}
		write("**审计状态**：%s\n\n", status)
	}
	write("## 1. 概述\n\n### 1.1 测试范围\n- 源码版本：%s，共 %d 个文件、%d 字节。\n- 审计目标：%s\n- 审计上下文：AI 任务 #%d。\n- 覆盖说明：本文汇总已登记发现，不表示所有文件或漏洞类别均已审查。%s\n\n### 1.2 语言、技术栈与框架识别\n见发现中的语言字段；未登记的语言/框架/版本属于证据缺口，需补充项目画像。\n\n### 1.3 测试方法\n按 CodeAudit 的 DATAFLOW/AUTHZ/STATE/CONFIG/MEMORY 五条主线、source→sink 数据流及业务语义分析。源码片段来自实际 source_read 的固定版本。\n\n", v.ID, v.FileCount, v.TotalBytes, r.Goal, r.TaskID, reportText(r.ErrorMessage, "未运行时验证；依赖部署或配置的判断保留为待验证。"))
	counts := map[string]int{}
	for _, finding := range findings {
		counts[finding.Severity]++
	}
	write("## 2. 风险概要\n\n### 2.1 漏洞统计\n| 严重等级 | 数量 |\n|---|---|\n")
	for _, level := range []string{"critical", "high", "medium", "low", "info"} {
		write("| %s | %d |\n", labels[level], counts[level])
	}
	write("| 合计 | %d |\n\n### 2.2 漏洞清单\n| 编号 | 漏洞名称 | 语言 | 类别 | 严重等级 | 验证结论 |\n|---|---|---|---|---|---|\n", len(findings))
	ids := map[int64]string{}
	for _, finding := range findings {
		var e CodeEvidence
		_ = json.Unmarshal(finding.Evidence, &e)
		prefix := e.Track
		if prefix == "DATAFLOW" {
			prefix = "CODE"
		}
		if prefix == "MEMORY" {
			prefix = "MEM"
		}
		if prefix == "STATE" {
			prefix = "LOGIC"
		}
		if prefix == "" {
			prefix = "CODE"
		}
		for _, candidate := range []string{"SQLI", "CMDI", "SSRF", "XSS", "AUTHZ", "BOLA", "SECRET", "CONFIG", "DESER", "RCE", "PATH"} {
			if strings.Contains(strings.ToUpper(finding.VulnClass), candidate) {
				prefix = candidate
				break
			}
		}
		id := fmt.Sprintf("%s-%03d", prefix, finding.ID)
		ids[finding.ID] = id
		conclusion := "仅源码确认，未运行时验证"
		if e.Verification == "runtime_required" {
			conclusion = "源码无法判定，需运行时验证"
		}
		write("| %s | %s | %s | %s | %s | %s |\n", id, tableText(finding.DisplayName), tableText(reportText(e.Language, "待补充")), tableText(finding.VulnClass), labels[finding.Severity], conclusion)
	}
	write("\n### 2.3 总体评价\n当前已登记 %d 项源码发现。零发现不等于安全；未闭合链路、未覆盖模块和运行时条件应继续核查。\n\n## 3. 漏洞详情\n", len(findings))
	for _, finding := range findings {
		var e CodeEvidence
		_ = json.Unmarshal(finding.Evidence, &e)
		conclusion := "仅源码确认，未运行时验证"
		if e.Verification == "runtime_required" {
			conclusion = "源码无法判定，需运行时验证"
		}
		write("\n### [%s] %s\n\n| 项 | 内容 |\n|---|---|\n| 漏洞编号 | %s |\n| 语言 | %s |\n| 漏洞类别 | %s |\n| 严重等级 | %s |\n| CWE | %s |\n| 验证结论 | %s |\n\n#### 1. 漏洞名称\n%s\n\n#### 2. 产生原因 / 代码位置\n**根因**：%s\n\n**代码位置**：%s:%d–%d\n\n**入口**：%s\n\n**数据流 / 语义证据**：\n%s\n\n**关键代码（固定版本）**：\n~~~~\n%s\n~~~~\n\n**现有防护 / 绕过分析**：%s\n\n**业务/API 语义证据**：%s\n\n**内存生命周期证据**：%s\n\n", ids[finding.ID], finding.DisplayName, ids[finding.ID], tableText(reportText(e.Language, "待补充")), tableText(finding.VulnClass), labels[finding.Severity], tableText(reportText(e.CWE, "未登记")), conclusion, finding.DisplayName, finding.Summary, e.Path, e.StartLine, e.EndLine, e.EntryPoint, e.Trace, e.Snippet, reportText(e.DefenseAnalysis, "未单独登记，需结合上述链路复核现有防护。"), reportText(e.BusinessEvidence, "未登记；AUTHZ/STATE/API 类需补充主体、资源、操作及状态约束。"), reportText(e.MemoryEvidence, "未登记；MEMORY 类需补充分配、使用、释放和边界证据，其他类型不适用。"))
		write("#### 3. 漏洞 PoC\n**HTTP 原始请求 · 理论方案，未实际发送/运行**：\n%s\n\n#### 4. 测试环境验证结果\n**结论**：%s。\n\n**未验证原因 / 证据缺口**：%s\n\n**源码层证据**：%s，文件 SHA-256 %s。\n\n**请求与响应 / 运行输入输出**：不适用，本工作台未执行运行时验证。\n\n#### 5. 修复建议\n%s\n\n#### 6. 利用链 / 组合利用（按需）\n%s\n\n", renderAuditPoC(e.PoC), conclusion, reportText(e.RuntimeNotes, "当前执行配置仅支持源码审计，未提供运行时验证证据。"), e.Trace, e.FileSHA256, e.Recommendation, reportText(e.ExploitChain, "未登记组合利用链；如仅单点问题，请在复核中明确适用性。"))
	}
	write("\n## 4. 修复优先级建议\n")
	for _, finding := range findings {
		write("- %s · %s：%s\n", ids[finding.ID], labels[finding.Severity], finding.DisplayName)
	}
	write("\n## 5. 加固通用建议\n统一对象与租户授权；采用参数化查询和上下文编码；密钥集中管理；锁定依赖与生产配置；建立回归、覆盖矩阵和修复复核。结合实际技术栈实施，避免把通用建议当作已发现漏洞。\n\n## 6. 附录\n- 6.1 方法：CodeAudit code-security-audit / java-security-audit；方法库摘要 %s。\n- 6.2 术语：source_only 表示源码确认，runtime_required 表示源码不足以定性；两者均未运行时验证。\n- 6.3 参考：各发现中登记的 CWE；未提供的 CVE 和版本不作推断。\n", r.SkillDigest)
	if len(r.Checkpoints) > 0 {
		write("\n### 6.4 审计阶段与覆盖说明\n\n阶段完成仅表示登记了相应范围的审查结论，不代表全部源码无漏洞。\n\n| 阶段 | 状态 | 覆盖与缺口 |\n|---|---|---|\n")
		byPhase := map[string]AuditCheckpoint{}
		for _, item := range r.Checkpoints {
			byPhase[item.Phase] = item
		}
		for _, phase := range AuditPhases {
			item := byPhase[phase]
			summary := item.Summary
			if phase == "REPORT" && item.Status == "reviewed" {
				summary = "完整分析见本次对话 audit_workflow 的 REPORT 记录；本报告统计和发现取自平台证据。"
			}
			write("| %s | %s | %s |\n", phase, tableText(reportText(item.Status, "pending")), tableText(summary))
		}
	}
	name := strings.Map(func(ch rune) rune {
		if ch < ' ' || strings.ContainsRune("/\\:*?\"<>|", ch) {
			return '_'
		}
		return ch
	}, filepath.Base(p.DisplayName))
	return AuditReport{Filename: fmt.Sprintf("安全测试报告_%s_%s.md", name, r.CreatedAt.Format("2006-01-02")), Markdown: out.String()}
}
