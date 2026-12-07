package aivuln

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	"gorm.io/gorm"
)

// A saved vulnerability remains readable after its task's disposable workspace
// is reclaimed. Evidence bodies already live in the immutable evidence store.
func (s *Service) deletedTaskEvidence(ctx context.Context, db *gorm.DB, user, id int) ([]Evidence, error) {
	type finding struct {
		ID, TaskID             int64
		Name, Evidence, Report string
	}
	var findings []finding
	err := db.WithContext(ctx).Raw(`SELECT f.id,f.task_id,f.name,f.evidence,f.report FROM ai_finding_risk_link l JOIN tianqiong_ai.findings f ON f.id=l.finding_id JOIN ai_task t ON t.id=l.task_id JOIN ai_resource_deletion d ON d.task_id=t.id AND d.kind='task' AND NOT d.delete_vulnerabilities WHERE l.vulnerability_id=? AND t.tenant_id=? AND t.owner_user_id=? AND t.deleted_at IS NOT NULL ORDER BY f.id`, id, assets.DefaultTenantID, user).Scan(&findings).Error
	if err != nil {
		return nil, err
	}
	out := []Evidence{}
	for _, f := range findings {
		out = append(out, Evidence{Name: fmt.Sprintf("任务 #%d · %s", f.TaskID, f.Name), Source: "retained_task", Text: strings.TrimSpace(f.Evidence + "\n\n" + f.Report)})
		var snapshots []struct{ ID, ReqHead, RespHead, ReqHash, RespHash, URL string }
		if err = db.Raw(`SELECT s.id,s.req_head,s.resp_head,s.req_hash,s.resp_hash,s.url FROM tianqiong_ai.finding_traffic_bindings b JOIN tianqiong_ai.traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=? ORDER BY b.position,b.id`, f.ID).Scan(&snapshots).Error; err != nil {
			return nil, err
		}
		for _, snapshot := range snapshots {
			item := Evidence{Name: snapshot.URL, Source: "retained_task", Request: snapshot.ReqHead, Response: snapshot.RespHead}
			for _, body := range []struct {
				hash string
				dest *string
			}{{snapshot.ReqHash, &item.Request}, {snapshot.RespHash, &item.Response}} {
				if body.hash == "" {
					continue
				}
				data := s.retainedEvidenceBlob(user, body.hash)
				*body.dest += "\r\n\r\n" + data.Text
				item.Truncated = item.Truncated || data.Truncated
				if data.Error != "" {
					item.Error = data.Error
				}
			}
			out = append(out, item)
		}
	}
	return out, nil
}
func (s *Service) retainedEvidenceBlob(user int, hash string) Evidence {
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		return Evidence{Error: "证据哈希无效"}
	}
	if _, err := hex.DecodeString(hash); err != nil {
		return Evidence{Error: "证据哈希无效"}
	}
	root, err := os.OpenRoot(filepath.Join(s.root, assets.DefaultTenantID, fmt.Sprintf("user-%d", user), "evidence"))
	if err != nil {
		return Evidence{Error: "证据文件不可读取"}
	}
	defer root.Close()
	out := readEvidence(root, filepath.Join("blobs", hash[:2], hash+".bin"))
	if !out.Truncated && out.Error == "" && out.SHA256 != hash {
		out.Text = ""
		out.Error = "证据内容校验失败"
	}
	return out
}
