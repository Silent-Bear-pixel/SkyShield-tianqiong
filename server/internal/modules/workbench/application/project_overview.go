package application

import (
	"context"
	"time"
)

type SeverityCounts struct {
	Critical int64 `json:"critical"`
	High     int64 `json:"high"`
	Medium   int64 `json:"medium"`
	Low      int64 `json:"low"`
	Info     int64 `json:"info"`
	Unknown  int64 `json:"unknown"`
}

type ProjectMetrics struct {
	ID               string     `json:"id"`
	DisplayName      string     `json:"displayName"`
	OrganizationName string     `json:"organizationName"`
	FindingCount     int64      `json:"findingCount"`
	TypeCount        int64      `json:"typeCount"`
	RunCount         int64      `json:"runCount"`
	LastAuditAt      *time.Time `json:"lastAuditAt"`
	SeverityCounts
}

type FindingTypeCount struct {
	VulnClass string `json:"vulnclass" gorm:"column:vulnclass"`
	Count     int64  `json:"count"`
}

type ProjectOverview struct {
	ProjectCount         int64 `json:"projectCount"`
	ProjectsWithFindings int64 `json:"projectsWithFindings"`
	FindingCount         int64 `json:"findingCount"`
	TypeCount            int64 `json:"typeCount"`
	RunCount             int64 `json:"runCount"`
	SeverityCounts
	Types     []FindingTypeCount `json:"types" gorm:"-"`
	Projects  []ProjectMetrics   `json:"projects" gorm:"-"`
	Page      int                `json:"page"`
	PageSize  int                `json:"pageSize"`
	UpdatedAt time.Time          `json:"updatedAt"`
}

func (f *Facade) Overview(ctx context.Context, user int, project string, page, size int) (ProjectOverview, error) {
	if user <= 0 || page < 1 || page > 100000 || size < 1 || size > 100 || (project != "" && !ValidID(project)) {
		return ProjectOverview{}, ErrInvalid
	}
	return f.Store.ProjectOverview(ctx, user, project, page, size)
}
