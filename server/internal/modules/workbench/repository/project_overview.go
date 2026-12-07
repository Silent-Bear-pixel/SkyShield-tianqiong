package repository

import (
	"context"
	"database/sql"
	"time"

	assetapp "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"gorm.io/gorm"
)

// Fingerprints are unique per project, across revisions and repeated runs.
// Choose the latest saved occurrence for classification and severity. Historical
// evidence and fixed/reviewed findings remain counted; this is not a live-risk SLA.
const overviewCTE = `WITH projects AS (
 SELECT p.id,p.display_name,p.created_at,org.name AS organization_name` + ownerJoin + `
 WHERE ` + ownerWhere + ` AND p.kind='code_audit' AND (?='' OR p.id::text=?)
), runs AS (
 SELECT r.id,r.project_id,r.created_at FROM public.workbench_run r
 JOIN projects p ON p.id=r.project_id JOIN public.ai_task t ON t.id=r.task_id AND t.deleted_at IS NULL
), occurrences AS (
 SELECT r.project_id,'ai:'||o.fingerprint AS fingerprint,o.created_at,o.finding_id::text AS occurrence_id,
 COALESCE(NULLIF(btrim(f.vulnclass),''),'未分类') AS vulnclass,
 CASE WHEN lower(f.severity) IN ('critical','high','medium','low','info') THEN lower(f.severity) ELSE 'unknown' END AS severity
 FROM public.workbench_finding_occurrence o JOIN runs r ON r.id=o.run_id JOIN tianqiong_ai.findings f ON f.id=o.finding_id
), latest AS (
 SELECT DISTINCT ON(project_id,fingerprint) project_id,vulnclass,severity FROM occurrences
 ORDER BY project_id,fingerprint,created_at DESC,occurrence_id DESC
) `

const severityAggregates = `count(*) FILTER(WHERE severity='critical') AS critical,
 count(*) FILTER(WHERE severity='high') AS high,count(*) FILTER(WHERE severity='medium') AS medium,
 count(*) FILTER(WHERE severity='low') AS low,count(*) FILTER(WHERE severity='info') AS info,
 count(*) FILTER(WHERE severity='unknown') AS unknown`

func (s *Store) ProjectOverview(ctx context.Context, user int, project string, page, size int) (app.ProjectOverview, error) {
	out := app.ProjectOverview{Types: []app.FindingTypeCount{}, Projects: []app.ProjectMetrics{}, Page: page, PageSize: size}
	// All cards, charts and the paged project table share one read snapshot.
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if project != "" {
			reader := &Store{DB: tx}
			if _, err := reader.GetProject(ctx, user, project, false); err != nil {
				return err
			}
		}
		args := []any{assetapp.DefaultTenantID, user, project, project}
		query := overviewCTE + `SELECT (SELECT count(*) FROM projects) AS project_count,
   (SELECT count(DISTINCT project_id) FROM latest) AS projects_with_findings,
   (SELECT count(*) FROM runs) AS run_count,count(*) AS finding_count,count(DISTINCT vulnclass) AS type_count,` + severityAggregates + ` FROM latest`
		if err := tx.Raw(query, args...).Scan(&out).Error; err != nil {
			return err
		}
		if err := tx.Raw(overviewCTE+`SELECT vulnclass,count(*) AS count FROM latest GROUP BY vulnclass ORDER BY count DESC,vulnclass`, args...).Scan(&out.Types).Error; err != nil {
			return err
		}
		query = overviewCTE + `, counts AS (SELECT project_id,count(*) AS finding_count,count(DISTINCT vulnclass) AS type_count,` + severityAggregates + ` FROM latest GROUP BY project_id),
   audit_counts AS (SELECT project_id,count(*) AS run_count,max(created_at) AS last_audit_at FROM runs GROUP BY project_id)
   SELECT p.id::text,p.display_name,p.organization_name,COALESCE(c.finding_count,0) AS finding_count,COALESCE(c.type_count,0) AS type_count,
   COALESCE(a.run_count,0) AS run_count,a.last_audit_at,
   COALESCE(c.critical,0) AS critical,COALESCE(c.high,0) AS high,COALESCE(c.medium,0) AS medium,COALESCE(c.low,0) AS low,
   COALESCE(c.info,0) AS info,COALESCE(c.unknown,0) AS unknown FROM projects p LEFT JOIN counts c ON c.project_id=p.id LEFT JOIN audit_counts a ON a.project_id=p.id
   ORDER BY COALESCE(c.critical,0) DESC,COALESCE(c.high,0) DESC,COALESCE(c.finding_count,0) DESC,p.created_at DESC,p.id LIMIT ? OFFSET ?`
		return tx.Raw(query, append(args, size, (page-1)*size)...).Scan(&out.Projects).Error
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	out.UpdatedAt = time.Now().UTC()
	return out, err
}
