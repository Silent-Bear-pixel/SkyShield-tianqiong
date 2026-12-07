package repository

import (
	"context"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func (s *Store) Observation(ctx context.Context, user int, project, id string) (*app.Observation, error) {
	if _, e := s.GetProject(ctx, user, project, false); e != nil {
		return nil, e
	}
	var out app.Observation
	e := s.DB.WithContext(ctx).Raw(`SELECT id::text,scan_id::text,host(ip) AS ip,port,kind,status,details,observed_at FROM intranet_observation WHERE project_id=? AND id=?`, project, id).Scan(&out).Error
	if e != nil {
		return nil, e
	}
	if out.ID == "" {
		return nil, app.ErrNotFound
	}
	return &out, nil
}
