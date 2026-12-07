package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"gorm.io/gorm"
)

// Repeated runs of the same immutable image share findings by fingerprint.
// Different images remain distinct: identical addresses/names do not prove
// that a vulnerability is the same across firmware versions.
const overviewCTE = `WITH projects AS (
 SELECT p.id,p.display_name,p.created_at,o.name AS organization_name` + projectJoin + `
 WHERE ` + projectWhere + ` AND (?='' OR p.id::text=?)
), categories AS (SELECT key,value FROM jsonb_each_text(?::jsonb)), runs AS (
 SELECT r.id,r.project_id,r.image_id,r.created_at,r.report,t.status,t.queued
 FROM public.firmware_run r JOIN projects p ON p.id=r.project_id
 JOIN public.ai_task t ON t.id=r.task_id AND t.deleted_at IS NULL
), latest AS (
 SELECT DISTINCT ON(r.project_id,r.image_id,f.fingerprint) r.project_id,r.image_id,
 COALESCE(c.value,NULLIF(btrim(f.data->>'category'),''),'未分类') AS category,
 CASE WHEN lower(f.data->>'severity') IN ('critical','high','medium','low','info') THEN lower(f.data->>'severity') ELSE 'unknown' END AS severity
 FROM public.firmware_finding f JOIN runs r ON r.id=f.run_id
 LEFT JOIN categories c ON c.key=f.data->>'category'
 ORDER BY r.project_id,r.image_id,f.fingerprint,f.created_at DESC,f.id DESC
) `

const severityAggregates = `count(*) FILTER(WHERE severity='critical') AS critical,
 count(*) FILTER(WHERE severity='high') AS high,count(*) FILTER(WHERE severity='medium') AS medium,
 count(*) FILTER(WHERE severity='low') AS low,count(*) FILTER(WHERE severity='info') AS info,
 count(*) FILTER(WHERE severity='unknown') AS unknown`

func (s *Store) Overview(ctx context.Context, user int, projectID string, page, size int) (app.Overview, error) {
	out := app.Overview{Types: []app.FindingTypeCount{}, Projects: []app.ProjectMetrics{}, Page: page, PageSize: size}
	labels := map[string]string{}
	for _, check := range app.Baseline {
		labels[check.ID] = check.Category
	}
	rawLabels, _ := json.Marshal(labels)
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if projectID != "" {
			if _, err := project(tx, user, projectID, false, false); err != nil {
				return err
			}
		}
		args := []any{assets.DefaultTenantID, user, projectID, projectID, string(rawLabels)}
		query := overviewCTE + `SELECT (SELECT count(*) FROM projects) AS project_count,
 (SELECT count(DISTINCT project_id) FROM latest) AS projects_with_findings,
 (SELECT count(*) FROM firmware_image i JOIN projects p ON p.id=i.project_id) AS image_count,
 (SELECT count(*) FROM runs) AS run_count,(SELECT count(*) FROM runs WHERE queued OR status='running') AS running_count,
 (SELECT count(*) FROM runs WHERE report<>'') AS report_count,count(*) AS finding_count,count(DISTINCT category) AS type_count,` + severityAggregates + ` FROM latest`
		if err := tx.Raw(query, args...).Scan(&out).Error; err != nil {
			return err
		}
		if err := tx.Raw(overviewCTE+`SELECT category,count(*) AS count FROM latest GROUP BY category ORDER BY count DESC,category`, args...).Scan(&out.Types).Error; err != nil {
			return err
		}
		query = overviewCTE + `, counts AS (
 SELECT project_id,count(*) AS finding_count,count(DISTINCT category) AS type_count,` + severityAggregates + ` FROM latest GROUP BY project_id
), audit_counts AS (SELECT project_id,count(*) AS run_count,max(created_at) AS last_audit_at FROM runs GROUP BY project_id),
 image_counts AS (SELECT i.project_id,count(*) AS image_count FROM firmware_image i JOIN projects p ON p.id=i.project_id GROUP BY i.project_id)
 SELECT p.id::text,p.display_name,p.organization_name,COALESCE(i.image_count,0) AS image_count,
 COALESCE(c.finding_count,0) AS finding_count,COALESCE(c.type_count,0) AS type_count,
 COALESCE(a.run_count,0) AS run_count,a.last_audit_at,
 COALESCE(c.critical,0) AS critical,COALESCE(c.high,0) AS high,COALESCE(c.medium,0) AS medium,
 COALESCE(c.low,0) AS low,COALESCE(c.info,0) AS info,COALESCE(c.unknown,0) AS unknown
 FROM projects p LEFT JOIN counts c ON c.project_id=p.id LEFT JOIN audit_counts a ON a.project_id=p.id LEFT JOIN image_counts i ON i.project_id=p.id
 ORDER BY COALESCE(c.critical,0) DESC,COALESCE(c.high,0) DESC,COALESCE(c.finding_count,0) DESC,p.created_at DESC,p.id LIMIT ? OFFSET ?`
		return tx.Raw(query, append(args, size, (page-1)*size)...).Scan(&out.Projects).Error
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	out.UpdatedAt = time.Now().UTC()
	return out, err
}
