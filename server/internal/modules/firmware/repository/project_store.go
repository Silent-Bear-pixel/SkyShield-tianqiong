package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"gorm.io/gorm"
)

type Store struct {
	DB         *gorm.DB
	CreateTask func(context.Context, *gorm.DB, aiapp.CreateTaskInput) (*aiapp.Task, error)
}

const projectJoin = ` FROM public.firmware_project p JOIN public.organization o ON o.id=p.organization_id AND o.deleted_at IS NULL
 JOIN public.tenant_membership m ON m.tenant_id=p.tenant_id AND m.user_id=p.owner_user_id
 JOIN public.auth_user u ON u.id=m.user_id AND u.is_active JOIN public.tenant ten ON ten.id=m.tenant_id AND ten.status='active' `
const projectWhere = ` p.tenant_id=? AND p.owner_user_id=? AND p.deleted_at IS NULL `
const projectColumns = `p.id::text,p.display_name,p.description,p.organization_id,o.name AS organization_name,p.asset_id,p.created_at,
 (SELECT count(*) FROM firmware_image i WHERE i.project_id=p.id) AS image_count,
 (SELECT count(*) FROM firmware_run r JOIN ai_task t ON t.id=r.task_id AND t.deleted_at IS NULL WHERE r.project_id=p.id) AS run_count,
 (SELECT count(DISTINCT (r.image_id,f.fingerprint)) FROM firmware_finding f JOIN firmware_run r ON r.id=f.run_id JOIN ai_task t ON t.id=r.task_id AND t.deleted_at IS NULL WHERE r.project_id=p.id) AS finding_count`

func project(tx *gorm.DB, user int, id string, write, lock bool) (*app.Project, error) {
	extra := ""
	if write {
		extra = " AND m.role IN ('admin','analyst')"
	}
	if lock {
		extra += " FOR UPDATE OF p FOR SHARE OF o,m,u,ten"
	}
	var out app.Project
	q := tx.Raw(`SELECT `+projectColumns+projectJoin+` WHERE `+projectWhere+` AND p.id=?`+extra, assets.DefaultTenantID, user, id).Scan(&out)
	if q.Error != nil {
		return nil, q.Error
	}
	if out.ID == "" {
		return nil, app.ErrNotFound
	}
	return &out, nil
}
func (s *Store) GetProject(ctx context.Context, user int, id string, write bool) (*app.Project, error) {
	return project(s.DB.WithContext(ctx), user, id, write, false)
}
func (s *Store) ListProjects(ctx context.Context, user, page, size int) ([]app.Project, int64, error) {
	out := []app.Project{}
	var total int64
	tx := s.DB.WithContext(ctx)
	if e := tx.Raw(`SELECT count(*)`+projectJoin+` WHERE `+projectWhere, assets.DefaultTenantID, user).Scan(&total).Error; e != nil {
		return nil, 0, e
	}
	e := tx.Raw(`SELECT `+projectColumns+projectJoin+` WHERE `+projectWhere+` ORDER BY p.created_at DESC,p.id LIMIT ? OFFSET ?`, assets.DefaultTenantID, user, size, (page-1)*size).Scan(&out).Error
	return out, total, e
}
func (s *Store) CreateProject(ctx context.Context, user int, in app.CreateProject) (*app.Project, error) {
	id := uuid.NewString()
	e := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var role string
		e := tx.Raw(`SELECT m.role FROM tenant_membership m JOIN auth_user u ON u.id=m.user_id AND u.is_active JOIN tenant t ON t.id=m.tenant_id AND t.status='active' WHERE m.tenant_id=? AND m.user_id=? FOR SHARE OF m,u,t`, assets.DefaultTenantID, user).Row().Scan(&role)
		if errors.Is(e, sql.ErrNoRows) {
			return app.ErrForbidden
		}
		if e != nil {
			return e
		}
		if role != "admin" && role != "analyst" {
			return app.ErrForbidden
		}
		var org int
		e = tx.Raw(`SELECT id FROM organization WHERE id=? AND deleted_at IS NULL FOR SHARE`, in.OrganizationID).Row().Scan(&org)
		if errors.Is(e, sql.ErrNoRows) {
			return app.ErrNotFound
		}
		if e != nil {
			return e
		}
		var asset int64
		if e = tx.Raw(`SELECT tq_register_asset_v2(?,'app',?,?,NULL,NULL,clock_timestamp())`, assets.DefaultTenantID, "workbench:firmware_audit:"+id, in.DisplayName).Row().Scan(&asset); e != nil {
			return e
		}
		if e = tx.Exec(`INSERT INTO firmware_project(id,tenant_id,owner_user_id,organization_id,asset_id,display_name,description) VALUES(?,?,?,?,?,?,?)`, id, assets.DefaultTenantID, user, org, asset, in.DisplayName, in.Description).Error; e != nil {
			return e
		}
		payload, _ := json.Marshal(map[string]any{"type": "app", "appName": in.DisplayName, "workbenchKind": app.Kind, "firmwareProjectId": id, "organizationId": org})
		return tx.Exec(`INSERT INTO asset_observation(tenant_id,asset_id,organization_id,created_by,origin,source_key,request_fingerprint,payload) VALUES(?,?,?,?,'manual',?,?,?::jsonb)`, assets.DefaultTenantID, asset, org, user, "firmware-project:"+id, id, string(payload)).Error
	})
	if e != nil {
		return nil, e
	}
	return s.GetProject(ctx, user, id, false)
}
func (s *Store) Images(ctx context.Context, user int, id string, page, size int) ([]app.Image, int64, error) {
	if _, e := s.GetProject(ctx, user, id, false); e != nil {
		return nil, 0, e
	}
	out := []app.Image{}
	var total int64
	q := s.DB.WithContext(ctx).Table("firmware_image").Where("project_id=?", id)
	if e := q.Count(&total).Error; e != nil {
		return nil, 0, e
	}
	e := q.Order("created_at DESC,id").Limit(size).Offset((page - 1) * size).Find(&out).Error
	return out, total, e
}
func (s *Store) SaveImage(ctx context.Context, user int, in app.Image) (*app.Image, error) {
	var out app.Image
	e := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if _, e := project(tx, user, in.ProjectID, true, true); e != nil {
			return e
		}
		if e := tx.Exec(`INSERT INTO firmware_image(id,project_id,display_name,sha256,size,storage_key) VALUES(?,?,?,?,?,?) ON CONFLICT(project_id,sha256) DO NOTHING`, in.ID, in.ProjectID, in.DisplayName, in.SHA256, in.Size, in.StorageKey).Error; e != nil {
			return e
		}
		return tx.Table("firmware_image").Where("project_id=? AND sha256=?", in.ProjectID, in.SHA256).Take(&out).Error
	})
	return &out, e
}
func (s *Store) DeleteProject(ctx context.Context, user int, id string) error {
	_, err := s.DeleteProjectData(ctx, user, id)
	return err
}
