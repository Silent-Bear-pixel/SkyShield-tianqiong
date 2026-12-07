package repository

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	assetapp "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	model "github.com/yyhuni/lunafox/server/internal/modules/workbench/repository/persistence"
	"gorm.io/gorm"
)

type Store struct {
	DB         *gorm.DB
	CreateTask func(context.Context, *gorm.DB, aiapp.CreateTaskInput) (*aiapp.Task, error)
}

const ownerJoin = ` FROM public.workbench_project p JOIN public.organization org ON org.id=p.organization_id AND org.deleted_at IS NULL
 JOIN public.tenant_membership m ON m.tenant_id=p.tenant_id AND m.user_id=p.owner_user_id
 JOIN public.auth_user u ON u.id=m.user_id AND u.is_active JOIN public.tenant ten ON ten.id=m.tenant_id AND ten.status='active' `
const ownerWhere = ` p.tenant_id=? AND p.owner_user_id=? AND p.deleted_at IS NULL `
const projectColumns = `p.id::text,p.display_name,p.kind,p.organization_id,org.name AS organization_name,p.asset_id,p.description,p.created_at`

func (s *Store) GetProject(ctx context.Context, user int, id string, write bool) (*app.Project, error) {
	var p app.Project
	extra := ""
	if write {
		extra = " AND m.role IN ('admin','analyst')"
	}
	result := s.DB.WithContext(ctx).Raw(`SELECT `+projectColumns+ownerJoin+` WHERE `+ownerWhere+` AND p.id=?`+extra, assetapp.DefaultTenantID, user, id).Scan(&p)
	if result.Error != nil {
		return nil, result.Error
	}
	if p.ID == "" {
		return nil, app.ErrNotFound
	}
	return &p, nil
}

func (s *Store) ListProjects(ctx context.Context, user, page, size int) ([]app.Project, int64, error) {
	items := []app.Project{}
	var total int64
	args := []any{assetapp.DefaultTenantID, user}
	if err := s.DB.WithContext(ctx).Raw(`SELECT count(*)`+ownerJoin+` WHERE `+ownerWhere, args...).Scan(&total).Error; err != nil {
		return nil, 0, err
	}
	err := s.DB.WithContext(ctx).Raw(`SELECT `+projectColumns+ownerJoin+` WHERE `+ownerWhere+` ORDER BY p.created_at DESC,p.id LIMIT ? OFFSET ?`, append(args, size, (page-1)*size)...).Scan(&items).Error
	return items, total, err
}

func (s *Store) CreateProject(ctx context.Context, user int, in app.CreateProject) (*app.Project, error) {
	id := uuid.NewString()
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var role string
		err := tx.Raw(`SELECT m.role FROM public.tenant_membership m JOIN public.auth_user u ON u.id=m.user_id AND u.is_active JOIN public.tenant t ON t.id=m.tenant_id AND t.status='active' WHERE m.tenant_id=? AND m.user_id=? FOR SHARE OF m,u,t`, assetapp.DefaultTenantID, user).Row().Scan(&role)
		if errors.Is(err, sql.ErrNoRows) {
			return app.ErrNotFound
		}
		if err != nil {
			return err
		}
		if role != "analyst" && role != "admin" {
			return app.ErrForbidden
		}
		var org int
		err = tx.Raw(`SELECT id FROM public.organization WHERE id=? AND deleted_at IS NULL FOR SHARE`, in.OrganizationID).Row().Scan(&org)
		if errors.Is(err, sql.ErrNoRows) {
			return app.ErrNotFound
		}
		if err != nil {
			return err
		}
		var asset int64
		if err = tx.Raw(`SELECT public.tq_register_asset_v2(?,'app',?,?,NULL,NULL,clock_timestamp())`, assetapp.DefaultTenantID, "workbench:code_audit:"+id, in.DisplayName).Row().Scan(&asset); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{"name": in.DisplayName, "workbenchKind": app.CodeAudit, "workbenchProjectId": id, "organizationId": org})
		if err = tx.Exec(`INSERT INTO public.asset_observation(tenant_id,asset_id,organization_id,created_by,origin,source_key,request_fingerprint,payload) VALUES(?,?,?,?,'manual',?,?,?::jsonb)`, assetapp.DefaultTenantID, asset, org, user, "workbench:"+id, id, string(payload)).Error; err != nil {
			return err
		}
		return tx.Exec(`INSERT INTO public.workbench_project(id,tenant_id,owner_user_id,organization_id,asset_id,kind,display_name,description) VALUES(?,?,?,?,?,'code_audit',?,?)`, id, assetapp.DefaultTenantID, user, org, asset, in.DisplayName, in.Description).Error
	})
	if err != nil {
		return nil, err
	}
	return s.GetProject(ctx, user, id, false)
}

// Hold authorization and organization rows for every write transaction.
func lockProject(ctx context.Context, tx *gorm.DB, user int, id string) (*app.Project, error) {
	var p app.Project
	q := tx.WithContext(ctx).Raw(`SELECT `+projectColumns+ownerJoin+` WHERE `+ownerWhere+` AND p.id=? AND p.kind='code_audit' AND m.role IN ('admin','analyst') FOR SHARE OF p,org,m,u,ten`, assetapp.DefaultTenantID, user, id).Scan(&p)
	if q.Error != nil {
		return nil, q.Error
	}
	if p.ID == "" {
		return nil, app.ErrNotFound
	}
	return &p, nil
}

func (s *Store) ListRevisions(ctx context.Context, user int, project string, page, size int) ([]app.Revision, int64, error) {
	if _, err := s.GetProject(ctx, user, project, false); err != nil {
		return nil, 0, err
	}
	items := []app.Revision{}
	var total int64
	q := s.DB.WithContext(ctx).Table("code_audit_revision").Where("project_id=?", project)
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	err := q.Select("id,project_id,display_name,sha256,file_count,total_bytes,created_at").Order("created_at DESC,id").Limit(size).Offset((page - 1) * size).Scan(&items).Error
	return items, total, err
}

func (s *Store) SaveRevision(ctx context.Context, user int, project, name, digest string, files []app.SourceFile) (*app.Revision, error) {
	var out app.Revision
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if _, err := lockProject(ctx, tx, user, project); err != nil {
			return err
		}
		var total int64
		for _, f := range files {
			total += f.Size
		}
		id := uuid.NewString()
		result := tx.Exec(`INSERT INTO public.code_audit_revision(id,project_id,display_name,sha256,file_count,total_bytes) VALUES(?,?,?,?,?,?) ON CONFLICT(project_id,sha256) DO NOTHING`, id, project, name, digest, len(files), total)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected > 0 {
			rows := make([]model.SourceFile, 0, len(files))
			for _, f := range files {
				rows = append(rows, model.SourceFile{RevisionID: id, Path: f.Path, SHA256: f.SHA256, Size: f.Size, Text: f.Text, Content: f.Content})
			}
			if err := tx.Table("code_audit_file").CreateInBatches(&rows, 100).Error; err != nil {
				return err
			}
		}
		return tx.Table("code_audit_revision").Where("project_id=? AND sha256=?", project, digest).Take(&out).Error
	})
	return &out, err
}

const runColumns = `r.id::text,r.project_id::text,r.revision_id::text,r.task_id,t.status,t.queued,t.error_message,t.goal,r.skill_digest,r.created_at,t.completed_at,(SELECT count(*) FROM public.workbench_finding_occurrence f WHERE f.run_id=r.id) AS finding_count`

func (s *Store) ListRuns(ctx context.Context, user int, project string, page, size int) ([]app.Run, int64, error) {
	if _, err := s.GetProject(ctx, user, project, false); err != nil {
		return nil, 0, err
	}
	items := []app.Run{}
	var total int64
	if err := s.DB.WithContext(ctx).Raw(`SELECT count(*) FROM public.workbench_run r JOIN public.ai_task t ON t.id=r.task_id WHERE r.project_id=? AND t.deleted_at IS NULL`, project).Scan(&total).Error; err != nil {
		return nil, 0, err
	}
	err := s.DB.WithContext(ctx).Raw(`SELECT `+runColumns+` FROM public.workbench_run r JOIN public.ai_task t ON t.id=r.task_id WHERE r.project_id=? AND t.deleted_at IS NULL ORDER BY r.created_at DESC,r.id LIMIT ? OFFSET ?`, project, size, (page-1)*size).Scan(&items).Error
	return items, total, err
}

func (s *Store) CreateRun(ctx context.Context, user int, project string, in app.CreateRun, skills string) (*app.Run, error) {
	var out app.Run
	raw, _ := json.Marshal(in)
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		p, err := lockProject(ctx, tx, user, project)
		if err != nil {
			return err
		}
		if err = tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended(?,0))`, project+in.RequestID).Error; err != nil {
			return err
		}
		var deleted bool
		if err = tx.Raw(`SELECT EXISTS(SELECT 1 FROM public.code_audit_run_deletion WHERE project_id=? AND request_id=?)`, project, in.RequestID).Scan(&deleted).Error; err != nil {
			return err
		}
		if deleted {
			return app.ErrRunDeleted
		}
		var prior struct{ ID, RequestHash string }
		if err = tx.Raw(`SELECT id::text,request_hash FROM public.workbench_run WHERE project_id=? AND request_id=?`, project, in.RequestID).Scan(&prior).Error; err != nil {
			return err
		}
		if prior.ID != "" {
			if prior.RequestHash != digest {
				return app.ErrConflict
			}
			return tx.Raw(`SELECT `+runColumns+` FROM public.workbench_run r JOIN public.ai_task t ON t.id=r.task_id WHERE r.id=?`, prior.ID).Scan(&out).Error
		}
		var revision app.Revision
		q := tx.Table("code_audit_revision").Where("project_id=? AND id=?", project, in.RevisionID).Take(&revision)
		if errors.Is(q.Error, gorm.ErrRecordNotFound) {
			return app.ErrNotFound
		}
		if q.Error != nil {
			return q.Error
		}
		coverage := false
		if s.CreateTask == nil {
			return errors.New("workbench task adapter is unavailable")
		}
		taskName := []rune(p.DisplayName)
		if len(taskName) > 190 {
			taskName = taskName[:190]
		}
		task, err := s.CreateTask(ctx, tx, aiapp.CreateTaskInput{UserID: user, Name: string(taskName) + " · 代码审计", Description: fmt.Sprintf("静态代码审计。源码版本 %s，SHA-256 %s，%d 个文件。先建立画像，再分类审计并记录覆盖范围、证据缺口和修复建议。", revision.ID, revision.SHA256, revision.FileCount), Goal: in.Goal, AssetIDs: []int64{p.AssetID}, LLMProfileIDs: in.LLMProfileIDs, WorkerCount: in.WorkerCount, MaxTurns: in.MaxTurns, TimeoutSeconds: in.TimeoutSeconds, CoverageEnabled: &coverage})
		if err != nil {
			return err
		}
		if err = tx.Exec(`UPDATE public.ai_task SET workbench_kind='code_audit' WHERE id=?`, task.ID).Error; err != nil {
			return err
		}
		id := uuid.NewString()
		if err = tx.Exec(`INSERT INTO public.workbench_run(id,project_id,revision_id,task_id,request_id,request_hash,execution_profile,skill_digest,chat_enabled) VALUES(?,?,?,?,?,?,'code_audit_static_v1',?,?)`, id, project, revision.ID, task.ID, in.RequestID, digest, skills, in.Conversation).Error; err != nil {
			return err
		}
		return tx.Raw(`SELECT `+runColumns+` FROM public.workbench_run r JOIN public.ai_task t ON t.id=r.task_id WHERE r.id=?`, id).Scan(&out).Error
	})
	return &out, err
}

func (s *Store) ListFindings(ctx context.Context, user int, project, run string, page, size int) ([]app.Finding, int64, error) {
	if _, err := s.GetProject(ctx, user, project, false); err != nil {
		return nil, 0, err
	}
	items := []app.Finding{}
	var total int64
	base := ` FROM public.workbench_finding_occurrence o JOIN public.workbench_run r ON r.id=o.run_id JOIN tianqiong_ai.findings f ON f.id=o.finding_id WHERE r.project_id=? AND r.id=?`
	if err := s.DB.WithContext(ctx).Raw(`SELECT count(*)`+base, project, run).Scan(&total).Error; err != nil {
		return nil, 0, err
	}
	err := s.DB.WithContext(ctx).Raw(`SELECT o.finding_id AS id,NULL::integer AS vulnerability_id,f.name AS display_name,f.vulnclass,f.severity,f.summary,o.evidence,(f.status IN ('confirmed','resolved','fixed','false_positive','ignored','duplicate','risk_accepted')) AS is_reviewed,o.created_at`+base+` ORDER BY o.finding_id DESC LIMIT ? OFFSET ?`, project, run, size, (page-1)*size).Scan(&items).Error
	return items, total, err
}

func (s *Store) GetRun(ctx context.Context, user int, project, id string) (*app.Run, error) {
	if _, err := s.GetProject(ctx, user, project, false); err != nil {
		return nil, err
	}
	var out app.Run
	q := s.DB.WithContext(ctx).Raw(`SELECT `+runColumns+` FROM public.workbench_run r JOIN public.ai_task t ON t.id=r.task_id WHERE r.project_id=? AND r.id=? AND t.deleted_at IS NULL`, project, id).Scan(&out)
	if q.Error != nil {
		return nil, q.Error
	}
	if out.ID == "" {
		return nil, app.ErrNotFound
	}
	if err := s.DB.WithContext(ctx).Raw(`SELECT phase,status,summary,updated_at FROM public.code_audit_checkpoint WHERE task_id=? ORDER BY updated_at,phase`, out.TaskID).Scan(&out.Checkpoints).Error; err != nil {
		return nil, err
	}
	return &out, nil
}
func (s *Store) GetRevision(ctx context.Context, user int, project, id string) (*app.Revision, error) {
	if _, err := s.GetProject(ctx, user, project, false); err != nil {
		return nil, err
	}
	var out app.Revision
	q := s.DB.WithContext(ctx).Table("code_audit_revision").Where("project_id=? AND id=?", project, id).Scan(&out)
	if q.Error != nil {
		return nil, q.Error
	}
	if out.ID == "" {
		return nil, app.ErrNotFound
	}
	return &out, nil
}
