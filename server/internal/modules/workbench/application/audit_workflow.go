package application

import (
	"fmt"
	"strings"
	"time"
)

var AuditPhases = []string{"PROFILE", "DATAFLOW", "AUTHZ", "STATE", "CONFIG", "MEMORY", "REVIEW", "REPORT"}

type AuditCheckpoint struct {
	Phase     string    `json:"phase"`
	Status    string    `json:"status"`
	Summary   string    `json:"summary"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func PendingAuditPhases(items []AuditCheckpoint) []string {
	states := map[string]string{}
	for _, item := range items {
		states[item.Phase] = item.Status
	}
	pending := []string{}
	for _, phase := range AuditPhases {
		if states[phase] == "" || states[phase] == "pending" {
			pending = append(pending, phase)
		}
	}
	return pending
}

func ValidateAuditCheckpoint(items []AuditCheckpoint, next AuditCheckpoint) error {
	known := false
	for _, phase := range AuditPhases {
		if phase == next.Phase {
			known = true
		}
	}
	if !known || (next.Status != "reviewed" && next.Status != "not_applicable" && next.Status != "blocked") {
		return fmt.Errorf("无效的阶段或状态")
	}
	if len(strings.TrimSpace(next.Summary)) < 12 || len(next.Summary) > 131072 {
		return fmt.Errorf("summary 必须说明实际覆盖范围、证据位置和缺口，长度 12–131072 字节")
	}
	if (next.Phase == "PROFILE" || next.Phase == "REVIEW" || next.Phase == "REPORT") && next.Status != "reviewed" {
		return fmt.Errorf("画像、复核和报告必须实际完成；材料不足需在总结和报告中明确说明")
	}
	states := map[string]string{}
	for _, item := range items {
		states[item.Phase] = item.Status
	}
	if next.Phase != "PROFILE" && states["PROFILE"] != "reviewed" {
		return fmt.Errorf("先完成 PROFILE 项目画像")
	}
	if next.Phase == "REVIEW" || next.Phase == "REPORT" {
		for _, phase := range AuditPhases[:6] {
			if states[phase] == "" || states[phase] == "pending" {
				return fmt.Errorf("先处理 %s 阶段，未完成范围不可跳过", phase)
			}
		}
	}
	if next.Phase == "REPORT" {
		if states["REVIEW"] != "reviewed" {
			return fmt.Errorf("先完成 REVIEW 复核")
		}
		for _, heading := range []string{"## 0", "## 1", "## 2", "## 3", "## 4", "## 5", "## 6"} {
			if !strings.Contains(next.Summary, heading) {
				return fmt.Errorf("REPORT summary 需保存完整 CodeAudit 报告，缺少 %s 章节", heading)
			}
		}
		if err := ValidateAuditReportPoCs(next.Summary); err != nil {
			return err
		}
	}
	return nil
}
