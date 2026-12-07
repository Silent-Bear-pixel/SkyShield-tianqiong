package application

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// This platform contract overrides the optional curl examples in the immutable
// upstream skill bundle. It applies to findings and the final chat report.
const AuditPoCInstructions = "PoC 必须使用 HTTP raw 原始请求报文，在 Markdown 中使用 ```http 代码块：请求行（方法 /路径?参数 HTTP/1.1）、Host、必要请求头、空行、请求体。多个步骤分别给出请求块及前置条件，不得用 curl、wget、Shell/Python 脚本代替或另附命令版本。只依据已读源码还原路由、参数和载荷；未知 Host、Token、Cookie、资源 ID 使用明确占位符，不能编造部署地址、响应或实测结果。无需填写 Content-Length，由复现工具按最终请求体计算。非 HTTP 入口写“不适用：非 HTTP 入口及原因”；源码不足以还原请求写“待补充：缺少的路由/参数证据”。所有请求均为理论方案、未实际发送。"

var rawRequestLine = regexp.MustCompile(`^[A-Z][A-Z0-9_-]* [^\s]+ HTTP/1\.[01]$`)
var rawHeaderName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
var pocFence = regexp.MustCompile("(?ms)^([`]{3}|[~]{3})([^\\n]*)\\n(.*?)^([`]{3}|[~]{3})[ \\t]*$")
var pocHeading = regexp.MustCompile(`(?i)^#{1,6}\s+.*(?:\bpoc\b|漏洞复现|复现请求)`)
var pocLabel = regexp.MustCompile(`(?i)^\s*(?:[-*]\s+)?(?:\*\*)?(?:漏洞\s*)?poc(?:\*\*)?\s*[:：]`)
var markdownHeading = regexp.MustCompile(`^(#{1,6})\s+`)
var shellPoCLine = regexp.MustCompile("(?im)^[ \\t]*(?:\\$[ \\t]+)?(?:curl|wget|httpie|python(?:3)?|bash|sh)(?:[ \\t]|$)|`curl[ \\t]")

func validateRawRequest(raw string) error {
	head, _, hasBodySeparator := strings.Cut(raw, "\n\n")
	if !hasBodySeparator {
		// A bodyless request may omit the final empty line in model output.
		head = strings.TrimRight(raw, "\n")
	}
	lines := strings.Split(head, "\n")
	if len(lines) < 2 || !rawRequestLine.MatchString(lines[0]) {
		return fmt.Errorf("需以“GET /path HTTP/1.1”等请求行开始，不能提交 curl 命令或 HTTP 响应")
	}
	hosts := 0
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !rawHeaderName.MatchString(name) || strings.ContainsAny(value, "\r\x00") {
			return fmt.Errorf("请求头格式无效；请求头与请求体之间必须有空行")
		}
		if strings.EqualFold(name, "Host") {
			hosts++
			if strings.TrimSpace(value) == "" {
				return fmt.Errorf("Host 不能为空；未知部署地址用 <TARGET_HOST> 占位")
			}
		}
	}
	if hosts != 1 {
		return fmt.Errorf("每个请求必须包含一个 Host 请求头，未知值用 <TARGET_HOST> 占位")
	}
	return nil
}

// NormalizeAuditPoC validates representation only; it never sends the request
// or claims that the endpoint, payload or vulnerability works at runtime.
func NormalizeAuditPoC(value string) (string, error) {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\r\n", "\n"))
	invalid := func(reason string) (string, error) {
		return "", invalidEvidence("poc", reason+"；请改为 HTTP raw 的 ```http 请求块，非 HTTP/材料不足时写“不适用：原因”或“待补充：缺少的证据”")
	}
	if value == "" {
		return invalid("不能为空")
	}
	if !validText(value, 16000) {
		return invalid("最多 16000 字节，不能含 NUL")
	}
	blocks := pocFence.FindAllStringSubmatchIndex(value, -1)
	if len(blocks) == 0 {
		if rawRequestLine.MatchString(strings.SplitN(value, "\n", 2)[0]) {
			if err := validateRawRequest(value); err != nil {
				return invalid(err.Error())
			}
			return "```http\n" + value + "\n\n```", nil
		}
		for _, line := range strings.Split(value, "\n") {
			for _, prefix := range []string{"不适用：", "待补充："} {
				if strings.HasPrefix(line, prefix) && len([]rune(strings.TrimSpace(strings.TrimPrefix(line, prefix)))) >= 4 && !shellPoCLine.MatchString(value) && !strings.Contains(value, "```") && !strings.Contains(value, "~~~") {
					return value, nil
				}
			}
		}
		return invalid("只接受原始 HTTP 请求，不接受命令或笼统的复现描述")
	}
	var out strings.Builder
	last := 0
	for _, block := range blocks {
		outside := value[last:block[0]]
		if shellPoCLine.MatchString(outside) || strings.Contains(outside, "```") || strings.Contains(outside, "~~~") {
			return invalid("请求块之外不能附加命令或未闭合的代码块")
		}
		language := strings.TrimSpace(value[block[4]:block[5]])
		if (language != "" && !strings.EqualFold(language, "http")) || value[block[2]:block[3]] != value[block[8]:block[9]] {
			return invalid("PoC 代码块语言必须为 http")
		}
		request := strings.Trim(value[block[6]:block[7]], "\n")
		if err := validateRawRequest(request); err != nil {
			return invalid(err.Error())
		}
		out.WriteString(outside)
		out.WriteString("```http\n" + request + "\n\n```")
		last = block[1]
	}
	tail := value[last:]
	if shellPoCLine.MatchString(tail) || strings.Contains(tail, "```") || strings.Contains(tail, "~~~") {
		return invalid("请求块之外不能附加命令或未闭合的代码块")
	}
	out.WriteString(tail)
	return out.String(), nil
}

func ValidateAuditReportPoCs(report string) error {
	_, err := transformAuditReportPoCs(report, NormalizeAuditPoC)
	return err
}

// Reusing a completed conversation must apply the current presentation contract
// without rewriting its saved REPORT checkpoint or chat history.
func PresentAuditReportPoCs(report string) string {
	result, _ := transformAuditReportPoCs(report, func(value string) (string, error) {
		return renderAuditPoC(value), nil
	})
	return result
}

func transformAuditReportPoCs(report string, transform func(string) (string, error)) (string, error) {
	lines := strings.Split(strings.ReplaceAll(report, "\r\n", "\n"), "\n")
	start, level, fence := -1, 0, ""
	last := 0
	var parts []string
	check := func(end int) error {
		if start < 0 {
			return nil
		}
		value, err := transform(strings.Join(lines[start:end], "\n"))
		if err != nil {
			return fmt.Errorf("REPORT 中的漏洞 PoC 格式不符合要求：%w", err)
		}
		parts = append(parts, strings.Join(lines[last:start], "\n"), value+"\n")
		last = end
		return nil
	}
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "```") || strings.HasPrefix(trim, "~~~") {
			if fence == "" {
				fence = trim[:3]
			} else if strings.HasPrefix(trim, fence) {
				fence = ""
			}
			continue
		}
		if fence != "" {
			continue
		}
		if start < 0 && pocLabel.MatchString(line) {
			start, level = i, 7
			continue
		}
		heading := markdownHeading.FindStringSubmatch(line)
		if heading == nil {
			continue
		}
		if start >= 0 && len(heading[1]) <= level {
			if err := check(i); err != nil {
				return "", err
			}
			start = -1
		}
		if start < 0 && pocHeading.MatchString(line) {
			start, level = i+1, len(heading[1])
		}
	}
	if err := check(len(lines)); err != nil {
		return "", err
	}
	if len(parts) == 0 {
		return report, nil
	}
	return strings.Join(append(parts, strings.Join(lines[last:], "\n")), "\n"), nil
}

func renderAuditPoC(value string) string {
	if !validText(value, 16000) {
		return "待补充：历史 PoC 长度或编码不符合请求格式约束。"
	}
	if normalized, err := NormalizeAuditPoC(value); err == nil {
		return normalized
	}
	if converted, err := legacyCurlPoC(value); err == nil {
		return "以下为历史命令的 HTTP 初始请求表示，未实际发送；部署协议与占位符需按测试环境确认。\n\n" + converted
	}
	return "待补充：原 PoC 未提供可可靠还原的 HTTP raw 请求，请依据源码补充方法、路由、请求头及请求体；非 HTTP 入口需说明原因。"
}

// PresentCodeFinding converts only the response projection. Historical evidence
// and fingerprints remain immutable; both the project panel and export use the
// same PoC presentation policy.
func PresentCodeFinding(finding Finding) Finding {
	var fields map[string]json.RawMessage
	if json.Unmarshal(finding.Evidence, &fields) != nil {
		return finding
	}
	var kind, poc string
	_ = json.Unmarshal(fields["kind"], &kind)
	if kind != CodeAudit || json.Unmarshal(fields["poc"], &poc) != nil || poc == "" {
		return finding
	}
	fields["poc"], _ = json.Marshal(renderAuditPoC(poc))
	finding.Evidence, _ = json.Marshal(fields)
	return finding
}
