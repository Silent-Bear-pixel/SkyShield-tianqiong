package application

// These are the existing audit workflow's purposes, not inferred execution
// order or newly scheduled worker jobs.
func AuditPhasePurpose(phase string) string {
	return map[string]string{
		"PROFILE":  "建立源码、模块与入口画像",
		"DATAFLOW": "追踪输入、危险调用与防护",
		"AUTHZ":    "审查认证、主体与资源授权",
		"STATE":    "审查业务状态、事务与幂等",
		"CONFIG":   "审查配置、凭据与管理接口",
		"MEMORY":   "审查内存与资源边界",
		"REVIEW":   "复核发现、误报与覆盖缺口",
		"REPORT":   "整理证据与静态审计报告",
	}[phase]
}
